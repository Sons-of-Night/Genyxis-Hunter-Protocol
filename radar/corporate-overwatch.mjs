/** Huntxr Corporate Overwatch: fixed Genyxis scope; read-only probes and evidence-backed review. */
import {open,realpath} from 'node:fs/promises';
import {constants} from 'node:fs';
import {createHash} from 'node:crypto';
import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
import {createHunt} from './hunt-engine.mjs';
import {openCases} from './overwatch-cases.mjs';
import {createSuricataMonitor} from './kali/suricata.mjs';

export const PROGRAM='AWahLqQDgzUWkGrbSb4XPrHEYw9cqrUn8jdkbs88cHEX';
export const GENESIS='Fm5EmBE3zsZB9yigTQ9EpRWXdRQGYGYzxHmg9k2hNxqK';
const INVENTORY='/home/anonymous/.local/share/genyxis-asset-inventory/vulnerability-current.json';
const CVE=/^CVE-[0-9]{4}-[0-9]{4,19}$/;
const PUBLIC_KEY=/^[1-9A-HJ-NP-Za-km-z]{32,44}$/;
const SIGNATURE=/^[1-9A-HJ-NP-Za-km-z]{64,100}$/;
const NODES=['vesper','bastion','umbra'];
const run=promisify(execFile);
const LIMIT=2*1024*1024;
const MAX_FINDINGS=256;
function text(v){return typeof v==='string'&&v.length>0&&v.length<=200&&!/[\u0000-\u001f\u007f]/.test(v);}
async function jsonResponse(r,limit=LIMIT){
 if(!r.ok||!r.body)throw Error('Source unavailable');
 const reader=r.body.getReader();let size=0;const chunks=[];
 try{while(true){const {done,value}=await reader.read();if(done)break;size+=value.byteLength;if(size>limit)throw Error('Source limit');chunks.push(Buffer.from(value));}}
 finally{await reader.cancel().catch(()=>{});reader.releaseLock();}
 return JSON.parse(Buffer.concat(chunks).toString('utf8'));
}
export function parseInventory(d,now){
 if(!d||d.schema!=='genyxis-vulnerability-inventory/2')throw Error('Invalid inventory schema');
 const stamp=Date.parse(d.completed_at);
 if(!Number.isFinite(stamp)||now-stamp<0||now-stamp>=86400000)throw Error('Inventory stale');
 if(['ubuntu','npm'].some(k=>d.sources?.[k]?.status!=='completed'))throw Error('Incomplete inventory');
 if(!Array.isArray(d.findings)||d.findings.length>10000)throw Error('Inventory bounds');
 const rows=new Map();
 for(const x of d.findings){
  if(!x||![x.ecosystem,x.package,x.version].every(text)||!Array.isArray(x.cves)||x.cves.length>10000||x.cves.some(c=>typeof c!=='string'||!CVE.test(c)))throw Error('Invalid inventory finding');
  const key=JSON.stringify([x.ecosystem,x.package,x.version]);
  const r=rows.get(key)||{ecosystem:x.ecosystem,package:x.package,version:x.version,cves:[]};
  r.cves=[...new Set([...r.cves,...x.cves])].sort();rows.set(key,r);
 }
 return {completedAt:stamp,assets:[...rows.values()],inventoryStatus:d.manifest_status==='pending_applicability_review'?'applicability_review':'unverified_applicability'};
}
async function readInventory(now,path=INVENTORY){
 if(await realpath(path)!==path)throw Error('Unexpected inventory path');
 const f=await open(path,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
 try{
  const before=await f.stat({bigint:true});
  if(!before.isFile()||before.nlink!==1n||before.uid!==BigInt(process.getuid())||before.mode&0o077n||before.size>16n*1024n*1024n)throw Error('Unsafe inventory');
  const bytes=await f.readFile();
  const after=await f.stat({bigint:true});
  if(BigInt(bytes.length)!==before.size||before.size!==after.size||before.mtimeNs!==after.mtimeNs||before.ctimeNs!==after.ctimeNs)throw Error('Inventory changed');
  return parseInventory(JSON.parse(bytes.toString('utf8')),now);
 }finally{await f.close();}
}
export function corporateFinding(kind,asset,detail,priority,next){
 return {id:createHash('sha256').update(JSON.stringify([kind,asset,detail])).digest('hex').slice(0,24),kind,asset,detail,priority,next};
}
const info=(state,extra={})=>({state,...extra});
export function createCorporateRadar({env=process.env,now=Date.now,fetchImpl=fetch,inventoryReader=readInventory,exec=run}={}){
 const hunt=createHunt({env,now,fetchImpl});
 const sensor=createSuricataMonitor(env.HUNTER_RADAR_SURICATA_EVE_FILE,{now});
 const cases=env.HUNTER_RADAR_CASE_DIR?openCases(env.HUNTER_RADAR_CASE_DIR):null;
 let caseState=cases?"ready":"not_configured";
 const assessDeny=new Set(String(env.HUNTER_RADAR_DENY_ADDRESSES||'').split(',').map(s=>s.trim()).filter(Boolean));
 if([...assessDeny].some(x=>!PUBLIC_KEY.test(x))||assessDeny.size>64)throw Error('Invalid deny inventory');
 let started=false,stopped=false,busy=null,timer=null,last=null,report=null;
 const active=new Set();
 async function get(url,body){
  const c=new AbortController();active.add(c);const deadline=setTimeout(()=>c.abort(),3500);
  try{return await jsonResponse(await fetchImpl(url,{redirect:'error',signal:c.signal,headers:{Accept:'application/json',...(body?{'Content-Type':'application/json'}:{})},...(body?{method:'POST',body:JSON.stringify(body)}:{})}));}
  finally{clearTimeout(deadline);active.delete(c);}
 }
 async function rpc(method,params=[]){
  const d=await get('http://127.0.0.1:28899',{jsonrpc:'2.0',id:1,method,params});
  if(d?.id!==1||d.error||!Object.hasOwn(d,'result'))throw Error('RPC response refused');return d.result;
 }
 async function chain(){
  try{
   if(await rpc('getGenesisHash')!==GENESIS)return info('identity_mismatch');
   const [slot,account,sigs]=await Promise.all([rpc('getSlot',[{commitment:'confirmed'}]),rpc('getAccountInfo',[PROGRAM,{encoding:'base64',dataSlice:{offset:0,length:0},commitment:'confirmed'}]),rpc('getSignaturesForAddress',[PROGRAM,{limit:50,commitment:'confirmed'}])]);
   if(!Number.isSafeInteger(slot)||slot<0||!account||!Array.isArray(sigs)||sigs.length>50||sigs.some(x=>!x||!SIGNATURE.test(x.signature??'')||!Number.isSafeInteger(x.slot)||x.slot<0||!Object.hasOwn(x,'err')))throw Error('Invalid scoped evidence');
   return info(account.value?.executable===true?'verified':'program_unavailable',{slot,program:PROGRAM,transactions:sigs.length,failed:sigs.filter(x=>x.err!==null).length,failedSignatures:sigs.filter(x=>x.err!==null).map(x=>({signature:x.signature,slot:x.slot})).slice(0,10),sampleLimit:50});
  }catch{return info('unavailable');}
 }
 async function node(name,i){
  try{
   const port=8080+i;
   const [d,f]=await Promise.all([get('http://127.0.0.1:'+port+'/v1/network/status'),get('http://127.0.0.1:'+port+'/__flytrap/health')]);
   const expected='genyxis-'+name;
   if(d?.node_id!==expected||f?.node_id!==expected||f?.service!=='genyxis-flytrap')return {name,state:'identity_mismatch'};
   if(!Number.isInteger(d.reachable_peers)||d.reachable_peers<0||d.reachable_peers>2)throw Error('Invalid peer evidence');
   return {name,state:d.status==='ready'&&f.status==='ready'&&d.reachable_peers===2?'verified':'review',peers:d.reachable_peers,flytrapMode:['observe','enforce'].includes(f.red_mode)?f.red_mode:'unverified'};
  }catch{return {name,state:'unavailable'};}
 }
 async function listeners(){
  try{
   const {stdout}=await exec('/usr/bin/ss',['-H','-lnt'],{timeout:2500,maxBuffer:262144,encoding:'utf8'});
   const allowed=new Set([8080,8081,8082,8180,8181,8182,4190,8766,8768,8772,28899,28900,29900,55418]);
   const rows=new Map();
   for(const line of stdout.split('\n')){
    const local=line.trim().split(/\s+/)[3]||'';const split=local.lastIndexOf(':');if(split<0)continue;
    const port=Number(local.slice(split+1));if(!allowed.has(port))continue;
    const host=local.slice(0,split).replace(/^\[|\]$/g,'');
    const scope=['127.0.0.1','::1'].includes(host)?'loopback':['0.0.0.0','::','*'].includes(host)?'wildcard':'nonloopback';
    if(scope!=='loopback')rows.set(port,scope);
   }
   return info('observed',{review:[...rows].map(([port,scope])=>({port,scope})).sort((a,b)=>a.port-b.port)});
  }catch{return info('unavailable');}
 }
 async function securityEvidence(){
  try{
   const p='/run/genyxis-shadow/status.json';const f=await open(p,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
   let d;
   try{
    const st=await f.stat();
    if(!st.isFile()||st.uid!==process.getuid()||st.mode&0o077||st.size>262144)throw Error('Unsafe evidence');
    d=JSON.parse((await f.readFile()).toString('utf8'));
   }finally{await f.close();}
   if(d?.schema!=='genyxis-shadow-observer/2'||!Number.isSafeInteger(d.timestamp_unix)||now()-d.timestamp_unix*1000<0||now()-d.timestamp_unix*1000>15000)throw Error('Stale observer');
   return info('observed',{intakeReady:d.event_intake_ready===true,alerts:Number.isSafeInteger(d.total_alerts_since_start)?d.total_alerts_since_start:null,findings:Number.isSafeInteger(d.total_findings_since_start)?d.total_findings_since_start:null});
  }catch{return info('unavailable');}
 }
 async function perform(){
  const checkedAt=now();
  const [c,n,l,inv,sec]=await Promise.all([chain(),Promise.all(NODES.map(node)),listeners(),inventoryReader(checkedAt).then(v=>info('fresh',v)).catch(()=>info('unavailable')),securityEvidence()]);
  const h=hunt.snapshot();
  const sensorSnapshot=sensor.snapshot();
  const sensorFresh=sensorSnapshot.configured&&sensorSnapshot.ready&&Number.isSafeInteger(sensorSnapshot.lastReadAt)&&checkedAt-sensorSnapshot.lastReadAt>=0&&checkedAt-sensorSnapshot.lastReadAt<15000;
  const findings=[];
  if(sensorFresh){for(const e of sensorSnapshot.events.slice(0,30)){if(!text(e.signature)||!Number.isSafeInteger(e.observedAt)||checkedAt-e.observedAt<0||checkedAt-e.observedAt>300000)continue;findings.push(corporateFinding('sensor_alert','Local Suricata',e.signature,'priority_review','Review the sensor alert against authorized Genyxis network traffic; do not assume attribution.'));}}
  if(c.state!=='verified')findings.push(corporateFinding('chain_identity','Genyxis Fresh-V2',c.state,'review','Verify the pinned validator and identity program through the approved operator workflow.'));
  if(c.state==='verified'&&c.failed>0)for(const f of c.failedSignatures)findings.push(corporateFinding('transaction_failure','Identity program','Signature '+f.signature+' at slot '+f.slot,'review','Inspect the transaction failure; it is not proof of hostile activity.'));
  for(const x of n)if(x.state!=='verified')findings.push(corporateFinding('node_coverage',x.name,x.state,'review','Inspect the node and Flytrap through the operator console.'));
  if(l.state==='observed')for(const x of l.review)findings.push(corporateFinding('binding_review','WSL host','TCP '+x.port+' '+x.scope,'review','Check this binding against the approved ingress and firewall design; binding alone does not prove internet exposure.'));
  else findings.push(corporateFinding('coverage','Host listeners','Observation unavailable','review','Restore local listener observation before assessing exposure.'));
  if(sec.state!=='observed'||!sec.intakeReady)findings.push(corporateFinding('coverage','SHADXW evidence feed','Security input not verified','review','Inspect independent observer feed readiness before concluding there is no malicious activity.'));
  if(sec.state==='observed'&&sec.alerts>0)findings.push(corporateFinding('sensor_review','SHADXW','Security alerts recorded this observer session','priority_review','Inspect SHADXW event evidence, correlate affected Genyxis components, and determine whether containment is justified.'));
  for(const x of h.integrity?.results||[])if(x.status!=='match')findings.push(corporateFinding('integrity',x.id,x.status,'review','Investigate the discrepancy against the approved baseline; do not accept drift automatically.'));
  let packageFindings=null,kevMatches=null;
  if(inv.state==='fresh'){
   packageFindings=inv.assets.length;
   const matches=hunt.matchCves([...new Set(inv.assets.flatMap(x=>x.cves))]);
   kevMatches=matches===null?null:0;
   for(const a of inv.assets){
    const known=matches===null?[]:a.cves.filter(x=>matches.has(x));
    if(kevMatches!==null)kevMatches+=known.length;
    findings.push({...corporateFinding('package_advisory',a.package+' '+a.version,a.ecosystem,known.length?'priority_review':'review',known.length?'Prioritize known-exploited CVE applicability and vendor remediation review.':'Review installed-version applicability and vendor remediation.'),cves:a.cves.slice(0,50),knownExploited:known.slice(0,50),cvesTruncated:a.cves.length>50});
   }
  }else findings.push(corporateFinding('coverage','Genyxis package inventory','Fresh completed inventory unavailable','review','Refresh the authorized package inventory; do not assume there are no vulnerabilities.'));
  findings.sort((a,b)=>(b.priority==='priority_review')-(a.priority==='priority_review')||a.kind.localeCompare(b.kind)||a.asset.localeCompare(b.asset));
  if(stopped)return;
  const current=[...new Map(findings.map(f=>[f.id,f])).values()].slice(0,MAX_FINDINGS);
  let tracked=[];
  if(cases){try{
   cases.observe(current,checkedAt,c.state==='verified'&&n.every(x=>x.state==='verified')&&l.state==='observed'&&inv.state==='fresh'&&sec.state==='observed'&&sec.intakeReady&&h.integrity?.status==='sampled'&&findings.length<=MAX_FINDINGS);
   tracked=cases.rows();caseState='ready';
  }catch{caseState='unavailable';}}
  report={checkedAt,chain:c,nodes:n,listeners:l,security:sec,sensor:{state:sensorFresh?'observed':sensorSnapshot.configured?'unverified':'not_configured',alerts:sensorFresh?sensorSnapshot.alerts:null},caseState,trackedCases:tracked,inventory:{state:inv.state,completedAt:inv.completedAt??null,packageFindings,kevMatches,applicability:inv.inventoryStatus??null},kev:h.feed,integrity:h.integrity,findings:findings.slice(0,MAX_FINDINGS),findingCount:findings.length,findingsTruncated:findings.length>MAX_FINDINGS};
  last=now();
 }
 function refresh(){if(stopped)return Promise.reject(Error('Observer stopped'));if(busy)return busy;busy=perform().finally(()=>{busy=null;});return busy;}
 function snapshot(){
  const fresh=last!==null&&now()>=last&&now()-last<120000;
  const r=fresh?report:null;
  return {product:'Huntxr',cluster:'genyxis-fresh-v2',scope:'genyxis-authorized-assets',mode:'defensive-observation',state:stopped?'stopped':!last?'pending':!fresh?'stale':r.chain.state==='verified'&&r.nodes.every(x=>x.state==='verified')&&r.inventory.state==='fresh'&&r.listeners.state==='observed'&&r.security.state==='observed'&&r.security.intakeReady&&r.kev.status==='fresh'&&r.integrity.status==='sampled'&&caseState==='ready'?'observing':'limited',sampledAt:last,investigationRunning:!!busy,report:r?{...r,caseState}:null,mainnetWideSubscription:false,automaticEnforcement:false,limitations:['Scoped observations only; no claim of full coverage.','Package advisories require applicability review; no confirmed compromise is inferred.','Chain sample covers up to 50 recent identity-program transactions.']};
 }
 function start(){if(started||stopped)return;started=true;hunt.start();sensor.start();void refresh().catch(()=>{});timer=setInterval(()=>void refresh().catch(()=>{}),60000);}
 function stop(){if(stopped)return;stopped=true;clearInterval(timer);for(const c of active)c.abort();hunt.stop();sensor.stop();if(cases)cases.close();}
 function assess(payload){
  const a=payload?.programIds,b=payload?.accounts;
  if(!Array.isArray(a)||!Array.isArray(b)||a.length>64||b.length>64||[...a,...b].some(x=>typeof x!=='string'||!PUBLIC_KEY.test(x)))throw Error('Invalid assessment scope');
  const matches=[...new Set([...a,...b].filter(x=>assessDeny.has(x)))];
  return {decision:matches.length?'deny':'no_match',matchedAddresses:matches,basis:matches.length?'Configured denylist match':'No configured denylist match',limitation:'Policy-only check; no transaction or network action.',appliesOnlyIfIntegrated:true};
 }
 function review(payload){if(stopped||!cases||caseState!=='ready'||last===null||now()-last<0||now()-last>=120000)throw Error('Case controls unavailable');const result=cases.review(payload,now());if(report)report.trackedCases=cases.rows();return result;}
 return {start,stop,snapshot,assess,refresh,review};
}
