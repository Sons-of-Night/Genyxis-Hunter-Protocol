#!/usr/bin/env node
/**
 * Hunter Radar: read-only observations of explicitly approved Genyxis assets.
 * No simulated activity, private keys, chain mutations, or interference with Genyxis.
 * Requires Node.js >=22 for built-in WebSocket.
 */
import http from 'node:http';
import {createHash, timingSafeEqual} from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { createSuricataMonitor } from './kali/suricata.mjs';
import {openEvidence} from './intelligence-core.mjs';
import {createHunt} from './hunt-engine.mjs';
import {createCorporateRadar} from './corporate-overwatch.mjs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
export const ADDRESS = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;
const SIGNATURE = /^[1-9A-HJ-NP-Za-km-z]{64,100}$/;
const HISTORY_LIMIT = 500;
const SIGNATURE_HISTORY_LIMIT = 65_536;
const TIMELINE_MINUTES = 15;
const MINUTE_MS = 60_000;
const ASSESS_BODY_LIMIT = 8_192;
export const MAX_WS_MESSAGE_BYTES = 256 * 1024;
const CONNECT_TIMEOUT_MS = 15000;
const SUBSCRIPTION_TIMEOUT_MS = 15000;
const FEED_TIMEOUT_MS = 30000;
const RPC_FRESH_MS = 60000;
const WS_SIZE_BOUNDS = [1024,4096,16384,65536,131072,MAX_WS_MESSAGE_BYTES];
const LOCAL_HOST = /^(?:localhost|127\.0\.0\.1)(?::([1-9][0-9]{0,4}))?$/i;

function trustedLocalRequest(req) {
  const host = req.headers.host;
  if (typeof host !== 'string') return false;
  const match = LOCAL_HOST.exec(host);
  if (!match || (match[1] && Number(match[1]) !== req.socket.localPort)) return false;
  const origin = req.headers.origin;
  if (origin !== undefined && origin.toLowerCase() !== 'http://' + host.toLowerCase()) return false;
  const site = req.headers['sec-fetch-site'];
  return site === undefined || site === 'same-origin' || site === 'none';
}
const MAX_WATCH = 12;

function addresses(text, max = 64) {
  const items = String(text || '').split(',').map(s => s.trim()).filter(Boolean);
  if (items.length > max || items.some(a => !ADDRESS.test(a))) {
    throw new Error('Invalid Solana address list or limit exceeded');
  }
  return [...new Set(items)];
}
function checkedEndpoint(raw, kind) {
  const url = new URL(raw);
  const allowed = kind === 'ws' ? ['wss:', 'ws:'] : ['https:', 'http:'];
  if (!allowed.includes(url.protocol) || url.username || url.password) throw new Error('Invalid RPC endpoint');
  if ((url.protocol === 'http:' || url.protocol === 'ws:') && !['127.0.0.1', 'localhost', '[::1]'].includes(url.hostname)) {
    throw new Error('Non-local RPC connections require TLS');
  }
  return url.toString();
}
export function assessPolicy(programIds, accounts, denySet) {
  if (!Array.isArray(programIds) || !Array.isArray(accounts) || programIds.length > 64 || accounts.length > 64
    || [...programIds, ...accounts].some(s => typeof s !== 'string' || !ADDRESS.test(s))) {
    throw new Error('Provide programIds and accounts as arrays of at most 64 Solana public keys each');
  }
  const matches = [...new Set([...programIds, ...accounts].filter(a => denySet.has(a)))];
  return {
    decision: matches.length ? 'deny' : 'no_match',
    matchedAddresses: matches,
    basis: matches.length ? 'Operator-configured denylist matched' : 'No configured denylist match',
    limitation: 'Policy-only check; does not simulate a transaction, validate ownership, prove safety, or block the Solana network.',
    appliesOnlyIfIntegrated: true
  };
}
export function normalizeObservation(notification, watchedAddress, denySet, now = Date.now()) {
  const result = notification?.params?.result;
  const value = result?.value;
  if (!value || typeof value.signature !== 'string' || !SIGNATURE.test(value.signature) || !Array.isArray(value.logs)) return null;
  const invoked = [...new Set(value.logs.map(s => {
    if (typeof s !== 'string') return null;
    const match = /^Program ([1-9A-HJ-NP-Za-km-z]{32,44}) invoke \[/.exec(s);
    return match?.[1] || null;
  }).filter(Boolean))];
  const matches = invoked.filter(program => denySet.has(program));
  const failed = value.err !== null && value.err !== undefined;
  // Bound provider error traversal explicitly; JSON.stringify stack limits vary by Node version.
  if (failed) {
    const pending = [[value.err, 0]];
    let count = 0;
    while (pending.length) {
      const [item, depth] = pending.pop();
      if (++count > 4096 || depth > 32) return null;
      if (item !== null && typeof item === 'object') {
        const children = Object.values(item);
        if (children.length + pending.length + count > 4096) return null;
        for (const child of children) pending.push([child, depth + 1]);
      }
    }
  }
  return {
    signature: value.signature,
    slot: Number.isSafeInteger(result?.context?.slot) ? result.context.slot : null,
    time: now, outcome: failed ? 'failed' : 'succeeded',
    programs: invoked.slice(0, 16), watchedAddresses: watchedAddress ? [watchedAddress] : [],
    policyMatches: matches, 
    error: failed ? JSON.stringify(value.err).slice(0, 160) : null,
    // A failed transaction or denylist match is NOT proof of malicious intent.
    finding: matches.length ? 'Configured policy match' : (failed ? 'Transaction failure' : 'Observed transaction')
  };
}
export function createRadar({
  env = process.env,
  now = () => Date.now(),
  webSocketFactory = url => new WebSocket(url),
  fetchImpl = fetch
} = {}) {
  const httpUrl = checkedEndpoint(env.HUNTER_RADAR_RPC_HTTP || 'https://api.mainnet.solana.com', 'http');
  const wsUrl = checkedEndpoint(env.HUNTER_RADAR_RPC_WS || httpUrl.replace(/^http/, 'ws'), 'ws');
  const watch = addresses(env.HUNTER_RADAR_WATCH_ADDRESSES, MAX_WATCH);
  const deny = new Set(addresses(env.HUNTER_RADAR_DENY_ADDRESSES));
  const rpcHost = new URL(httpUrl).hostname;
  const huntEngine = createHunt({env,now,fetchImpl});
  const evidencePath=env.HUNTER_RADAR_EVIDENCE_PATH;
  const evidenceKey=env.HUNTER_RADAR_EVIDENCE_KEY;
  if ((evidencePath!==undefined || evidenceKey!==undefined) && (!evidencePath || !/^[a-f0-9]{64}$/.test(evidenceKey??''))) throw Error('Evidence path and 32-byte hexadecimal key are required together');
  const evidence=evidencePath?openEvidence({path:evidencePath,key:Buffer.from(evidenceKey,'hex')}):null;
  let evidenceFailed=false;
  function archive(fn){
    if(!evidence||evidenceFailed||stopped) return;
    try{fn(evidence);}catch{evidenceFailed=true;}
  }
  function evidenceSummary(){
    if(!evidence) return {status:'not-configured'};
    if(evidenceFailed||stopped) return {status:evidenceFailed?'failed':'stopped'};
    try{return {status:'recording',...evidence.summary()};}catch{evidenceFailed=true;return {status:'failed'};}
  }
  const kaliSensor = createSuricataMonitor(env.HUNTER_RADAR_SURICATA_EVE_FILE,{now,
    onAlert:event=>archive(store=>store.recordSensor(event)),
    onGap:()=>archive(store=>store.recordGap('sensor-rotation-or-skip',now()))});
  let ws = null, stopped = false, connected = false, subscribed = false, lastEventAt = null;
  let rpcOk = false, currentSlot = null, lastRpcAt = null, rpcError = null;
  let lastError = null, reconnections = 0, gapCount = 0, reconnectTimer = null;
  let rejectedMessages = 0, retryStreak = 0;
  let connectionStartedAt = null, openedAt = null, lastChainAt = null, retireActive = null;
  let lastRpcSuccessAt = null, rpcInFlight = null, lastSlotAdvanceAt = null;
  let healthTimer = null, started = false;
  const fresh = (at,limit) => at !== null && now() >= at && now()-at < limit;
  const messageSizes = {textMessages:0,textBytes:0,maxTextBytes:0,oversizedMessages:0,nonTextMessages:0,counts:Array(WS_SIZE_BOUNDS.length+1).fill(0)};
  function measureText(bytes) {
    messageSizes.textMessages++;
    messageSizes.textBytes += bytes;
    messageSizes.maxTextBytes = Math.max(messageSizes.maxTextBytes,bytes);
    const index = WS_SIZE_BOUNDS.findIndex(bound=>bytes<=bound);
    messageSizes.counts[index===-1?WS_SIZE_BOUNDS.length:index]++;
  }
  let refreshTimer = null, totalObserved = 0, totalFailed = 0, totalPolicyMatches = 0;
  let totalWatchObserved = 0, checks = 0, denyRecommendations = 0, seq = 0;
  const events = new Map(), pending = new Map(), subscriptions = new Map();
  // Keep counting and deduplication independent of the dashboard's event list.
  const seenSignatures = new Map();
  const timeline = Array(TIMELINE_MINUTES);

  function record(observation) {
    if(observation.policyMatches.length) archive(store=>store.recordSolana(observation));
    const {signature, watchedAddresses} = observation;
    const watched = watchedAddresses.length > 0;
    const alreadyWatched = seenSignatures.get(signature);
    if (alreadyWatched !== undefined) {
      // Another approved-address subscription may report the same transaction.
      if (watched && !alreadyWatched) {
        seenSignatures.set(signature, true);
        totalWatchObserved++;
      }
      const retained = events.get(signature);
      if (retained && watched && !retained.watchedAddresses.includes(watchedAddresses[0])) {
        retained.watchedAddresses.push(watchedAddresses[0]);
      }
      return;
    }

    seenSignatures.set(signature, watched);
    if (seenSignatures.size > SIGNATURE_HISTORY_LIMIT) seenSignatures.delete(seenSignatures.keys().next().value);
    events.set(signature, observation);
    if (events.size > HISTORY_LIMIT) events.delete(events.keys().next().value);

    const minute = Math.floor(observation.time / MINUTE_MS);
    const index = minute % TIMELINE_MINUTES;
    if (timeline[index]?.minute !== minute) timeline[index] = {minute, observed:0, failed:0, policy:0};
    const bucket = timeline[index];
    bucket.observed++;
    totalObserved++;
    if (observation.outcome === 'failed') {
      bucket.failed++;
      totalFailed++;
    }
    if (observation.policyMatches.length) {
      bucket.policy++;
      totalPolicyMatches++;
    }
    if (watched) totalWatchObserved++;
  }
  function sendSubscription(socket, filter, watchAddress = null) {
    const id = ++seq;
    pending.set(id, watchAddress);
    socket.send(JSON.stringify({
      jsonrpc: '2.0', id, method: 'logsSubscribe',
      params: [filter, {commitment: 'confirmed'}]
    }));
  }
  function connect() {
    if (stopped || !watch.length) return;
    pending.clear(); subscriptions.clear(); subscribed = false; connected = false;
    connectionStartedAt = now(); openedAt = null; lastChainAt = null;
    try {
      const socket = webSocketFactory(wsUrl);
      ws = socket;
      const active = () => !stopped && ws === socket;
      const retire = (reason) => {
        if (!active()) return;
        ws = null; retireActive = null;
        noteGap(reason.includes('stale')?'stale-feed':reason.includes('subscription')?'subscription':'connection');
        connected = false; subscribed = false;
        pending.clear(); subscriptions.clear();
        if (reason) lastError = reason;
        try { socket.close(); } catch { /* Already retired. */ }
        reconnect();
      };
      retireActive = retire;
      socket.addEventListener('open', () => {
        if (!active() || connected) return;
        connected = true; openedAt = now(); lastError = null;
        try {
          for (const address of watch) sendSubscription(socket, {mentions:[address]}, address);
        } catch { retire('WebSocket subscription send failed'); }
      });
      socket.addEventListener('message', event => {
        if (!active() || !connected) return;
        if (typeof event.data !== 'string') {
          messageSizes.nonTextMessages++;
          rejectedMessages++; noteGap('invalid-message');
          lastError = 'Unsupported WebSocket message type';
          return;
        }
        const bytes = Buffer.byteLength(event.data,'utf8');
        measureText(bytes);
        if (bytes > MAX_WS_MESSAGE_BYTES) {
          messageSizes.oversizedMessages++;
          rejectedMessages++; noteGap('oversized-message');
          lastError = 'Oversized WebSocket message';
          return;
        }
        let message;
        try { message = JSON.parse(event.data); }
        catch { rejectedMessages++; noteGap('invalid-message'); return; }
        if (!message || typeof message !== 'object' || Array.isArray(message)) { rejectedMessages++; noteGap('invalid-message'); return; }
        if (Number.isInteger(message.id) && pending.has(message.id)) {
          if (message.error) {
            const reason = message.error.message;
            lastError = 'Subscription rejected: ' + (typeof reason === 'string' ? reason.slice(0, 130) : 'RPC error');
            retire(lastError);
            return;
          } else if (Number.isInteger(message.result)) {
            if (subscriptions.has(message.result)) { retire('Duplicate subscription identifier'); return; }
            subscriptions.set(message.result, pending.get(message.id));
          }
          pending.delete(message.id);
          subscribed = pending.size === 0 && subscriptions.size === watch.length;
          return;
        }
        if (message.method !== 'logsNotification') return;
        const address = subscriptions.get(message.params?.subscription);
        // Ignore notifications outside our acknowledged subscriptions.
        if (address === undefined) return;
        try {
          const observed = normalizeObservation(message, address, deny, now());
          if (!observed) { rejectedMessages++; noteGap('invalid-message'); return; }
          record(observed);
          lastEventAt = observed.time;
          if (subscribed) { lastChainAt = observed.time; retryStreak = 0; }
        } catch {
          rejectedMessages++; noteGap('invalid-message');
          lastError = 'Invalid transaction observation';
        }
      });
      socket.addEventListener('error', () => { retire('WebSocket connection error'); });
      socket.addEventListener('close', () => { retire('WebSocket disconnected'); });
    } catch { lastError = 'WebSocket setup failed'; if (retireActive) retireActive(lastError); else { noteGap('connection'); reconnect(); } }
  }
  function reconnect() {
    if (stopped || reconnectTimer) return;
    reconnections++; retryStreak++;
    reconnectTimer = setTimeout(() => {reconnectTimer = null; connect();}, Math.min(30000, 1000 * (2 ** Math.min(retryStreak, 5))));
  }
  function checkFeed() {
    if (stopped || !retireActive) return;
    if (!connected && !fresh(connectionStartedAt,CONNECT_TIMEOUT_MS)) retireActive('WebSocket connection timed out');
    else if (connected && !subscribed && !fresh(openedAt,SUBSCRIPTION_TIMEOUT_MS)) retireActive('Watched-address subscription timed out');
    // Approved accounts may be quiet indefinitely. Silence is not proof of a
    // failed socket or complete coverage; retain it without inventing events.
  }
  async function checkRpc() {
    if (stopped || !watch.length || rpcInFlight) return;
    const controller = new AbortController(); rpcInFlight = controller;
    const timeout = setTimeout(() => controller.abort(), 4500);
    try {
      const response = await fetchImpl(httpUrl, {
        method:'POST', headers:{'Content-Type':'application/json'},
        body:JSON.stringify({jsonrpc:'2.0',id:1,method:'getSlot',params:[{commitment:'confirmed'}]}),
        signal:controller.signal
      });
      if (!response.ok) throw new Error('HTTP ' + response.status);
      const body = await response.json();
      if (!Number.isSafeInteger(body.result) || body.result < 0) throw new Error('Bad getSlot response');
      if (stopped) return;
      if (controller.signal.aborted) throw new Error('RPC health check timed out');
      if (currentSlot !== null && body.result < currentSlot) throw new Error('RPC slot regressed');
      if (currentSlot !== null && body.result > currentSlot) lastSlotAdvanceAt = now();
      currentSlot = body.result; rpcOk = true; rpcError = null; lastRpcAt = now(); lastRpcSuccessAt = lastRpcAt;
    } catch { if (!stopped) { rpcOk = false; rpcError = 'RPC health check failed'; lastRpcAt = now(); } }
    finally { clearTimeout(timeout); if (rpcInFlight === controller) rpcInFlight = null; }
  }
  function assess(payload) {
    const result = assessPolicy(payload?.programIds, payload?.accounts, deny);
    checks++;
    if (result.decision === 'deny') denyRecommendations++;
    return result;
  }
  function noteGap(reason){gapCount++;archive(store=>store.recordGap(reason,now()));}
  function snapshot() {
    const currentMinute = Math.floor(now() / MINUTE_MS);
    const buckets = Array.from({length:TIMELINE_MINUTES}, (_, i) => {
      const offset = i - TIMELINE_MINUTES + 1;
      const minute = currentMinute + offset;
      const bucket = timeline[minute % TIMELINE_MINUTES];
      if (bucket?.minute !== minute) return {minute:offset, observed:0, failed:0, policy:0};
      return {...bucket, minute:offset};
    });
    const recent = [...events.values()].slice(-100).reverse();
    const chainFresh = connected && subscribed && fresh(lastChainAt,FEED_TIMEOUT_MS);
    const rpcFresh = rpcOk && fresh(lastRpcSuccessAt,RPC_FRESH_MS);
    const slotAdvancing = rpcFresh && fresh(lastSlotAdvanceAt,RPC_FRESH_MS);
    const feedStatus = stopped ? 'stopped' : !watch.length ? 'not-configured' : !connected ? 'disconnected' : !subscribed ? 'subscribing' : !rpcFresh || !slotAdvancing ? 'degraded' : !chainFresh ? 'awaiting-activity' : 'live';
    return {
      product:'Huntxr', chain:'Solana', cluster:'mainnet-beta', mode:'GENYXIS ASSET WATCH — READ ONLY',
      sourceHost:rpcHost, connected, subscribed, rpcOk, currentSlot, lastRpcAt,
      lastEventAt, lastError, rpcError, gapCount, rejectedMessages,
      feed:{status:feedStatus,chainFresh,rpcFresh,slotAdvancing,lastChainAt,lastRpcSuccessAt,lastSlotAdvanceAt,
        reconnections,retryStreak,connectTimeoutMs:CONNECT_TIMEOUT_MS,subscriptionTimeoutMs:SUBSCRIPTION_TIMEOUT_MS,
        observationTimeoutMs:FEED_TIMEOUT_MS,rpcFreshMs:RPC_FRESH_MS,coverage:'best-effort; never an authorization or complete-coverage signal'},
      messageSizes:{
        ...messageSizes, limitBytes:MAX_WS_MESSAGE_BYTES,
        boundsBytes:[...WS_SIZE_BOUNDS], counts:[...messageSizes.counts],
        scope:'Session totals for active socket text messages before parsing; final bucket exceeds limit.'
      },
      completeness:'Best-effort live feed. Provider throttling, disconnects and retention limits may omit transactions.',
      scope:'Only transaction logs mentioning explicitly configured Genyxis wallet/program addresses; no chain-wide subscription. Address ownership requires operator verification.',
      watchCount:watch.length, watchAddresses:watch, denylistSize:deny.size,
      sessionStartedAt:startedAt, hunt:huntEngine.snapshot(), intelligence:evidenceSummary(), kali:kaliSensor.snapshot(), counters:{
        observed:totalObserved, failed:totalFailed, policyMatches:totalPolicyMatches,
        watchObserved:totalWatchObserved, policyChecks:checks, denyRecommendations
      },
      buckets, events:recent
    };
  }
  const startedAt = now();
  function start() {
    if (started || stopped) return;
    started = true;
    kaliSensor.start();
    huntEngine.start();
    connect(); void checkRpc();
    refreshTimer = setInterval(() => { void checkRpc(); },25000);
    healthTimer = setInterval(checkFeed,1000);
  }
  function stop() {
    huntEngine.stop();
    kaliSensor.stop();
    if(evidence) evidence.close();
    stopped = true; connected=false; subscribed=false;
    if (reconnectTimer) clearTimeout(reconnectTimer);
    if (refreshTimer) clearInterval(refreshTimer);
    if (healthTimer) clearInterval(healthTimer);
    if (rpcInFlight) rpcInFlight.abort();
    const socket = ws;
    ws = null; retireActive = null;
    pending.clear(); subscriptions.clear();
    if (socket) { try { socket.close(); } catch {} }
  }
  return {start,stop,snapshot,assess,checkRpc,checkFeed};
}
// Local access only: Basic credentials are never sent to a remote service.
function createLocalAccess(env) {
  const operator = env.HUNTER_RADAR_OPERATOR_TOKEN;
  const viewer = env.HUNTER_RADAR_VIEWER_TOKEN;
  const investigator = env.HUNTER_RADAR_INVESTIGATOR_TOKEN;
  const valid = value => typeof value === 'string' && /^[0-9a-f]{64}$/.test(value);
  if (!valid(operator) || (viewer !== undefined && (!valid(viewer) || viewer === operator))) {
    throw new Error('Configure a 64-character lowercase hex operator token and, optionally, a distinct viewer token');
  }
  if(investigator!==undefined&&(!valid(investigator)||investigator===operator||investigator===viewer))throw Error('Invalid distinct investigation credential');
  const digest = value => createHash('sha256').update(value).digest();
  const credential = (role, token) => digest(Buffer.from(role+':'+token,'utf8').toString('base64'));
  const operatorDigest = credential('operator',operator);
  const viewerDigest = viewer === undefined ? null : credential('viewer',viewer);
  const investigatorDigest=investigator===undefined?null:credential('investigator',investigator);
  return header => {
    if (typeof header !== 'string' || header.length > 256) return null;
    const match = /^Basic ([A-Za-z0-9+/]+={0,2})$/i.exec(header);
    if (!match) return null;
    const supplied = digest(match[1]);
    const isOperator = timingSafeEqual(operatorDigest,supplied);
    const isViewer = viewerDigest !== null && timingSafeEqual(viewerDigest,supplied);
    const isInvestigator=investigatorDigest!==null&&timingSafeEqual(investigatorDigest,supplied);
    return isOperator ? 'operator' : isViewer ? 'viewer' : isInvestigator?'investigator':null;
  };
}

export function createServer(radar, {env=process.env}={}) {
  const authorize = createLocalAccess(env);
  const files = {'/':'index.html','/index.html':'index.html','/app.js':'app.js','/styles.css':'styles.css'};
  let lastInvestigation=0;
  const server = http.createServer(async (req,res) => {
    const security = {
      'Cache-Control':'no-store', 'X-Content-Type-Options':'nosniff',
      'X-Frame-Options':'DENY','Referrer-Policy':'no-referrer',
      'Cross-Origin-Resource-Policy':'same-origin',
      'Permissions-Policy':'camera=(), microphone=(), geolocation=()',
      'Content-Security-Policy':"default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
    };
    for (const [k,v] of Object.entries(security)) res.setHeader(k,v);
    // A loopback listener can still receive a browser request with a rebound hostname.
    if (!trustedLocalRequest(req)) {
      res.writeHead(403);res.end('Local origin required');return;
    }
    let url;
    try { url = new URL(req.url,'http://localhost'); }
    catch { res.writeHead(400);res.end('Invalid request target');return; }
    // Do not trust forwarded headers or expose this local-only service via a proxy.
    if (!['127.0.0.1','::1','::ffff:127.0.0.1'].includes(req.socket.remoteAddress)) {
      res.writeHead(403,{'Connection':'close'});res.end('Loopback access required');return;
    }
    const role = authorize(req.headers.authorization);
    if (!role) {
      res.writeHead(401,{'WWW-Authenticate':'Basic realm="Huntxr local", charset="UTF-8"','Connection':'close'});
      res.end('Authentication required');return;
    }
    if(req.method==='POST'&&req.url==='/api/hunt/refresh'){
      if(!['operator','investigator'].includes(role)||typeof radar.refresh!=='function'){res.writeHead(403);res.end('Investigation unavailable');return;}
      if(req.headers['content-type']!=='application/json'||req.headers['content-length']!=='2'||req.headers['transfer-encoding']!==undefined){res.writeHead(400);res.end('Exact empty object required');return;}
      try{
        const parts=[];let size=0;
        for await(const chunk of req){size+=chunk.length;if(size>2)throw Error('Body limit');parts.push(chunk);}
        if(Buffer.concat(parts).toString()!=='{}')throw Error('Exact empty object required');
        if(Date.now()-lastInvestigation<5000){res.writeHead(429);res.end('Investigation rate limit');return;}
        lastInvestigation=Date.now();
        await radar.refresh();
        res.writeHead(200,{'Content-Type':'application/json; charset=utf-8'});res.end(JSON.stringify(radar.snapshot()));
      }catch{if(!res.destroyed){res.writeHead(503);res.end('Investigation unavailable');}}
      return;
    }
    if(req.method==='POST'&&req.url==='/api/hunt/review'){
      if(!['operator','investigator'].includes(role)||typeof radar.review!=='function'){res.writeHead(403);res.end('Case review unavailable');return;}
      if(req.headers['content-type']!=='application/json'||req.headers['transfer-encoding']!==undefined||!/^([1-9][0-9]{0,3})$/.test(req.headers['content-length']??'')||Number(req.headers['content-length'])>512){res.writeHead(400);res.end('Invalid review body');return;}
      try{
        const chunks=[];let size=0;
        for await(const chunk of req){size+=chunk.length;if(size>512)throw Error('Body limit');chunks.push(chunk);}
        const d=JSON.parse(Buffer.concat(chunks).toString());
        const result=radar.review(d);
        res.writeHead(200,{'Content-Type':'application/json; charset=utf-8'});res.end(JSON.stringify(result));
      }catch{if(!res.destroyed){res.writeHead(409);res.end('Review refused; refresh current evidence');}}
      return;
    }
    if(role==='investigator'){res.writeHead(403);res.end('Investigation-only credential');return;}
    if (req.method === 'POST' && url.pathname === '/api/assess' && role !== 'operator') {
      res.writeHead(403,{'Connection':'close'});res.end('Operator permission required');return;
    }
    if (req.method === 'GET' && (url.pathname === '/api/snapshot' || url.pathname === '/api/health')) {
      res.writeHead(200,{'Content-Type':'application/json; charset=utf-8'});
      res.end(JSON.stringify(radar.snapshot())); return;
    }
    if (req.method === 'POST' && url.pathname === '/api/assess') {
      if (!/^application\/json(?:\s*;\s*charset\s*=\s*utf-8)?$/i.test(req.headers['content-type'] || '')) {
        res.writeHead(415);res.end('Expected application/json');return;
      }
      try {
        const chunks = [];
        let size = 0;
        for await (const chunk of req.iterator({destroyOnReturn:false})) {
          size += chunk.length;
          if (size > ASSESS_BODY_LIMIT) {
            res.writeHead(413, {'Connection':'close'});
            res.end('Request too large');
            return;
          }
          chunks.push(chunk);
        }
        const payload = JSON.parse(Buffer.concat(chunks, size).toString('utf8'));
        const result = radar.assess(payload);
        res.writeHead(200,{'Content-Type':'application/json; charset=utf-8'});
        res.end(JSON.stringify(result));
      } catch(error) {
        if (res.destroyed || req.socket.destroyed) return;
        res.writeHead(400,{'Content-Type':'application/json; charset=utf-8'});
        res.end(JSON.stringify({error:String(error.message).slice(0,180)}));
      }
      return;
    }
    if (req.method !== 'GET') {res.writeHead(405);res.end('Method not allowed');return;}
    if(typeof radar.review==='function'&&(url.pathname==='/'||url.pathname==='/index.html')){res.writeHead(303,{'Location':'http://127.0.0.1:8768/#huntxr'});res.end();return;}
    const name = files[url.pathname];
    if (!name) {res.writeHead(404);res.end('Not found');return;}
    try {
      const body = await readFile(join(HERE,'public',name));
      const mime = name.endsWith('.js')?'text/javascript':name.endsWith('.css')?'text/css':'text/html';
      res.writeHead(200,{'Content-Type':mime+'; charset=utf-8'});res.end(body);
    } catch {res.writeHead(500);res.end('Dashboard asset missing');}
  });
  server.requestTimeout = 10000;
  server.headersTimeout = 10000;
  server.keepAliveTimeout = 5000;
  server.maxHeadersCount = 50;
  return server;
}
if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const radar = createCorporateRadar();
  const port = Number(process.env.HUNTER_RADAR_PORT || '4190');
  if (!Number.isInteger(port) || port < 1024 || port > 65535) throw new Error('Invalid HUNTER_RADAR_PORT');
  const server = createServer(radar);
  server.listen(port,'127.0.0.1',()=>console.log('Hunter Radar listening at http://127.0.0.1:'+port+' — Genyxis scoped corporate overwatch'));
  radar.start();
  const shutdown=()=>{radar.stop();server.close();};
  process.on('SIGINT',shutdown);process.on('SIGTERM',shutdown);
}
