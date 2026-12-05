import test from 'node:test';
import assert from 'node:assert/strict';
import {createRadar} from '../server.mjs';

const A='11111111111111111111111111111111';
const B='TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA';
class Socket extends EventTarget {
  sent=[];closed=0;
  send(value){this.sent.push(JSON.parse(value));}
  close(){this.closed++;}
  emit(type,value){this.dispatchEvent(new MessageEvent(type,{data:JSON.stringify(value)}));}
}
test('Missing approved addresses never opens a chain connection or polls RPC',async t=>{
  let requests=0,sockets=0;
  const radar=createRadar({env:{},webSocketFactory:()=>{sockets++;throw Error('unexpected socket');},
    fetchImpl:async()=>{requests++;throw Error('unexpected request');}});
  t.after(()=>radar.stop());radar.start();await radar.checkRpc();radar.checkFeed();
  assert.equal(sockets,0);assert.equal(requests,0);
  assert.equal(radar.snapshot().feed.status,'not-configured');
  assert.equal(radar.snapshot().counters.observed,0);
});
test('Every approved subscription must be acknowledged; rejected watches retire the socket',t=>{
  const socket=new Socket();
  const radar=createRadar({env:{HUNTER_RADAR_WATCH_ADDRESSES:A+','+B+','+A},
    webSocketFactory:()=>socket,fetchImpl:async()=>({ok:false,status:503})});
  t.after(()=>radar.stop());radar.start();socket.emit('open',{});
  assert.deepEqual(socket.sent.map(m=>m.params[0]),[{mentions:[A]},{mentions:[B]}]);
  socket.emit('message',{id:1,result:4});
  assert.equal(radar.snapshot().subscribed,false);
  socket.emit('message',{id:2,error:{message:'subscription refused'}});
  assert.equal(socket.closed,1);assert.equal(radar.snapshot().subscribed,false);
  assert.equal(radar.snapshot().gapCount,1);
});
test('Quiet approved addresses report awaiting activity without reconnecting or inventing events',async t=>{
  let time=1700000000000,slot=100;
  const socket=new Socket();
  const radar=createRadar({env:{HUNTER_RADAR_WATCH_ADDRESSES:A},now:()=>time,
    webSocketFactory:()=>socket,fetchImpl:async()=>({ok:true,json:async()=>({result:slot})})});
  t.after(()=>radar.stop());radar.start();socket.emit('open',{});socket.emit('message',{id:1,result:4});
  await new Promise(resolve=>setImmediate(resolve));
  time+=600000;slot++;await radar.checkRpc();radar.checkFeed();
  const state=radar.snapshot();
  assert.equal(state.feed.status,'awaiting-activity');assert.equal(state.feed.chainFresh,false);
  assert.equal(socket.closed,0);assert.equal(state.gapCount,0);assert.equal(state.events.length,0);
  assert.equal(state.counters.observed,0);
});
test('Duplicate provider identifiers cannot qualify multiple watched addresses',t=>{
  const socket=new Socket();
  const radar=createRadar({env:{HUNTER_RADAR_WATCH_ADDRESSES:A+','+B},webSocketFactory:()=>socket,
    fetchImpl:async()=>({ok:false,status:503})});
  t.after(()=>radar.stop());radar.start();socket.emit('open',{});
  socket.emit('message',{id:1,result:4});socket.emit('message',{id:2,result:4});
  assert.equal(socket.closed,1);assert.equal(radar.snapshot().subscribed,false);
});
