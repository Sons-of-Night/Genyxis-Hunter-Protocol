import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,chmodSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {openCases} from '../overwatch-cases.mjs';
import {createCorporateRadar,parseInventory,corporateFinding,PROGRAM,GENESIS} from '../corporate-overwatch.mjs';
import {createServer} from '../server.mjs';
const fixtureTime=Date.now();
test('case history persists and remediation is not automatically certified',()=>{
 const dir=mkdtempSync(join(tmpdir(),'gx-hunt-case-'));chmodSync(dir,0o700);
 let store;
 try{
  const f=corporateFinding('package_advisory','test package','test only','review','Review applicability');
  store=openCases(dir);store.observe([f],fixtureTime,true);
  assert.equal(store.rows()[0].reviewStatus,'unreviewed');
  assert.throws(()=>store.review({id:f.id,action:'report_remediation',revision:0},fixtureTime));
  assert.equal(store.review({id:f.id,action:'start_review',revision:0},fixtureTime).revision,1);
  assert.throws(()=>store.review({id:f.id,action:'reopen',revision:0},fixtureTime));
  store.observe([],fixtureTime+1,false);
  assert.equal(store.rows()[0].inLatestSample,false);
  assert.equal(store.rows()[0].reviewStatus,'reviewing');
  store.review({id:f.id,action:'report_remediation',revision:1},fixtureTime+2);
  store.close();store=openCases(dir);
  assert.equal(store.rows()[0].reviewStatus,'remediation_reported');
  assert.equal(store.rows()[0].revision,2);
  assert.throws(()=>store.review({id:f.id,action:'unknown',revision:2},fixtureTime));
 }finally{if(store)store.close();rmSync(dir,{recursive:true,force:true});}
});
test('inventory rejects stale or incomplete data and deduplicates exact assets',()=>{
 const row={ecosystem:'npm',package:'test-fixture',version:'1.0.0',cves:['CVE-2025-1234']};
 const d={schema:'genyxis-vulnerability-inventory/2',completed_at:new Date(fixtureTime).toISOString(),sources:{ubuntu:{status:'completed'},npm:{status:'completed'}},findings:[row,row]};
 assert.equal(parseInventory(d,fixtureTime).assets.length,1);
 assert.throws(()=>parseInventory(d,fixtureTime+86400001));
 assert.throws(()=>parseInventory({...d,sources:{ubuntu:{status:'completed'}}},fixtureTime));
 assert.throws(()=>parseInventory({...d,findings:[{...row,cves:['not-cve']}]},fixtureTime));
});
test('scoped corporate read-only source requests and stale observation refusal',async()=>{
 const requests=[];let clock=fixtureTime;
 const fetchImpl=async(url,opts)=>{
  const u=new URL(url);assert.equal(u.hostname,'127.0.0.1');
  const q=opts.body?JSON.parse(opts.body):null;requests.push({url,q});
  let doc;
  if(q){
   assert.equal(u.port,'28899');
   if(q.method==='getGenesisHash')doc=GENESIS;
   else if(q.method==='getSlot')doc=20;
   else if(q.method==='getAccountInfo'){assert.equal(q.params[0],PROGRAM);doc={value:{executable:true}};}
   else if(q.method==='getSignaturesForAddress'){assert.equal(q.params[0],PROGRAM);assert.equal(q.params[1].limit,50);doc=[];}
   else throw Error('Unexpected RPC');
   doc={jsonrpc:'2.0',id:1,result:doc};
  }else{
   const i=Number(u.port)-8080;assert(i>=0&&i<=2);
   const node_id='genyxis-'+['vesper','bastion','umbra'][i];
   doc=u.pathname==='/__flytrap/health'?{node_id,service:'genyxis-flytrap',status:'ready',red_mode:'observe'}:{node_id,status:'ready',reachable_peers:2};
  }
  return new Response(JSON.stringify(doc),{status:200,headers:{'Content-Type':'application/json'}});
 };
 const r=createCorporateRadar({env:{},now:()=>clock,fetchImpl,inventoryReader:async()=>({completedAt:clock,assets:[],inventoryStatus:'applicability_review'}),exec:async()=>({stdout:''})});
 try{
  await r.refresh();let s=r.snapshot();
  assert.equal(s.scope,'genyxis-authorized-assets');assert.equal(s.mainnetWideSubscription,false);
  assert.equal(s.report.chain.state,'verified');
  assert(s.report.nodes.every(n=>n.state==='verified'));
  assert(requests.every(x=>!x.url.includes('mainnet')));
  assert.equal(s.automaticEnforcement,false);
  clock+=120001;s=r.snapshot();assert.equal(s.state,'stale');assert.equal(s.report,null);
 }finally{r.stop()}
});
test('investigator credentials limited to investigation and revision-checked review',async()=>{
 const op='1'.repeat(64),viewer='2'.repeat(64),investigator='3'.repeat(64);
 let count=0;
 const radar={snapshot:()=>({product:'Huntxr',scope:'genyxis-authorized-assets',state:'limited',sampledAt:fixtureTime,mainnetWideSubscription:false}),refresh:async()=>{count++},review:q=>({id:q.id,revision:q.revision+1,reviewStatus:'reviewing'})};
 const server=createServer(radar,{env:{HUNTER_RADAR_OPERATOR_TOKEN:op,HUNTER_RADAR_VIEWER_TOKEN:viewer,HUNTER_RADAR_INVESTIGATOR_TOKEN:investigator}});
 await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
 const base='http://127.0.0.1:'+server.address().port;
 const req=(route,role,key,body)=>fetch(base+route,{method:body===undefined?'GET':'POST',headers:{Authorization:'Basic '+Buffer.from(role+':'+key).toString('base64'),...(body===undefined?{}:{'Content-Type':'application/json'})},...(body===undefined?{}:{body})});
 try{
  assert.equal((await req('/api/hunt/refresh','viewer',viewer,'{}')).status,403);
  assert.equal((await req('/api/hunt/refresh','investigator',investigator,'{"x":1}')).status,400);
  assert.equal((await req('/api/hunt/refresh','investigator',investigator,'{}')).status,200);
  assert.equal(count,1);
  assert.equal((await req('/api/health','investigator',investigator)).status,403);
  assert.equal((await req('/api/hunt/review','viewer',viewer,JSON.stringify({id:'a'.repeat(24),action:'start_review',revision:0}))).status,403);
 }finally{server.closeAllConnections();await new Promise(resolve=>server.close(resolve))}
});
