import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import vm from 'node:vm';
const source=readFileSync(new URL('./desktop_ui.js',import.meta.url),'utf8').replace(/^import .*;\n/,'').replace('export class DesktopUI','class DesktopUI');
function harness(api){
 const elements=new Map(),sockets=[],rfbs=[],downloads=[];
 const document={createElement:tag=>tag==='canvas'?{width:0,height:0,getContext:()=>({drawImage(){}}),toBlob:cb=>cb({})}:{click(){downloads.push(this.download);}}};
 const URL={createObjectURL:()=>'blob:test',revokeObjectURL(){}};
 const element=id=>{if(!elements.has(id))elements.set(id,{textContent:'',disabled:false,addEventListener(){},removeEventListener(){},replaceChildren(){},querySelector(){return {width:720,height:1280};}});return elements.get(id);};
 class Socket{constructor(url,protocol){this.url=url;this.protocol=protocol;this.sent=[];sockets.push(this);}send(v){this.sent.push(v);}close(){this.closed=true;}}
 class RFB{constructor(target,socket){this.socket=socket;this.events={};rfbs.push(this);}addEventListener(type,fn){this.events[type]=fn;}disconnect(){this.disconnected=true;this.socket.close();}}
 const window={};vm.runInNewContext(source,{window,document,URL,RFB,WebSocket:Socket,crypto:{randomUUID:()=> 'request-key'},location:{protocol:'https:',host:'cloud.test'},setTimeout:()=>1,clearTimeout(){}});
 return {ui:new window.AgentsDesktopUI({element,api,project:'p',machine:'m',mode:'view'}),sockets,rfbs,element,downloads};
}
test('ticket is first socket message and never placed in URL; noVNC receives an existing channel',async()=>{
 const calls=[];const h=harness(async(path,method,body)=>{calls.push({path,method,body});return path.endsWith('/tickets')?{ticket:'secret-ticket'}:{desktop:{id:'d'}};});
 await h.ui.connect();const socket=h.sockets[0];assert.equal(socket.url,'wss://cloud.test/v1/projects/p/machines/m/desktops/d/attach');assert.equal(socket.protocol,'agents-cloud-desktop-v1');assert.equal(socket.sent.length,0);
 socket.onopen();assert.deepEqual(socket.sent,['{"ticket":"secret-ticket"}']);assert.equal(h.rfbs[0].socket,socket);assert.equal(h.rfbs[0].viewOnly,true);assert.equal(h.rfbs[0].resizeSession,false);
 h.ui.disconnect();assert.equal(socket.closed,true);assert.equal(h.rfbs[0].disconnected,true);await h.ui.connect();assert.equal(calls.filter(c=>c.path.endsWith('/desktops')).length,1);assert.equal(calls.filter(c=>c.path.endsWith('/tickets')).length,2);
});
test('dismiss during ticket issue cannot open a late socket',async()=>{
 let resolve;const h=harness(path=>path.endsWith('/tickets')?new Promise(r=>resolve=r):Promise.resolve({desktop:{id:'d'}}));
 const pending=h.ui.connect();await new Promise(r=>setImmediate(r));h.ui.dispose();resolve({ticket:'late'});await pending;assert.equal(h.sockets.length,0);
});
test('ambiguous create retries the identical key and never creates an automatic replacement',async()=>{
 const calls=[];let attempt=0;const h=harness(async(path,method,body)=>{calls.push(body);if(++attempt===1)throw Error('lost reply');return {desktop:{id:'d'}};});
 await h.ui.connect();assert.equal(h.sockets.length,0);await h.ui.connect();assert.equal(calls[0].key,calls[1].key);assert.equal(calls[0].mode,'view');
});
test('close access revokes before allowing new session creation',async()=>{
 const calls=[];const h=harness(async(path,method)=>{calls.push({path,method});return path.endsWith('/tickets')?{ticket:'t'}:{desktop:{id:'d'}};});
 await h.ui.connect();await h.ui.close();assert.equal(h.sockets[0].closed,true);assert.equal(calls.at(-1).method,'DELETE');assert.equal(calls.at(-1).path,'/v1/projects/p/machines/m/desktops/d');assert.equal(h.ui.id,null);
});

test('late prior-client failures cannot disconnect a replacement attachment',async()=>{
 const h=harness(async path=>path.endsWith('/tickets')?{ticket:'t'}:{desktop:{id:'d'}});
 await h.ui.connect();h.sockets[0].onopen();const previous=h.rfbs[0];h.ui.disconnect();await h.ui.connect();h.sockets[1].onopen();previous.events.credentialsrequired();previous.events.securityfailure();assert.equal(h.ui.socket,h.sockets[1]);assert.notEqual(h.sockets[1].closed,true);
});

test('a remote disconnect closes transport without disconnecting an already closed RFB client',async()=>{
 const h=harness(async path=>path.endsWith('/tickets')?{ticket:'t'}:{desktop:{id:'d'}});
 await h.ui.connect();h.sockets[0].onopen();h.rfbs[0].disconnect=()=>{throw Error('RFB is already disconnected');};h.rfbs[0].events.disconnect();
 assert.equal(h.sockets[0].closed,true);assert.equal(h.ui.socket,null);assert.equal(h.ui.rfb,null);assert.equal(h.element('desktop-connect').disabled,false);
});

// noVNC Websock.attach owns rawChannel.onclose. Its disconnect timer is cleared
// only when that asynchronous browser close event reaches its handler.
test('local disconnect preserves noVNC close delivery after a replacement connects',async()=>{
 const h=harness(async path=>path.endsWith('/tickets')?{ticket:'t'}:{desktop:{id:'d'}});
 await h.ui.connect();const old=h.sockets[0];old.onopen();const rfb=h.rfbs[0];
 let timerPending=false,closeDelivered=false;
 old.onclose=()=>{closeDelivered=true;timerPending=false;rfb.events.disconnect();};
 const ownedClose=old.onclose;
 rfb.disconnect=()=>{timerPending=true;old.close();};
 h.ui.disconnect();assert.equal(old.closed,true);assert.equal(timerPending,true);
 assert.equal(old.onclose,ownedClose,'noVNC must retain its transport close handler');
 await h.ui.connect();h.sockets[1].onopen();
 old.onclose();assert.equal(closeDelivered,true);assert.equal(timerPending,false);
 assert.equal(h.ui.socket,h.sockets[1]);assert.notEqual(h.sockets[1].closed,true);
});

test('native screenshot requires complete frame and clears on disconnect',async()=>{
 const h=harness(async path=>path.endsWith('/tickets')?{ticket:'t'}:{desktop:{id:'d'}});await h.ui.connect();h.sockets[0].onopen();assert.equal(h.element('desktop-screenshot').disabled,true);
 h.rfbs[0].events.completeframe({detail:{width:1280,height:800}});assert.equal(h.ui.frame,null);
 h.rfbs[0].events.completeframe({detail:{width:720,height:1280}});assert.equal(h.element('desktop-screenshot').disabled,false);await h.ui.screenshot();assert.equal(h.downloads.length,1);assert.match(h.downloads[0],/^android-m-d-/);
 h.ui.disconnect();assert.equal(h.ui.frame,null);assert.equal(h.element('desktop-screenshot').disabled,true);await h.ui.screenshot();assert.equal(h.downloads.length,1);
});
test('late screenshot encoding after revocation cannot download stale frame',async()=>{
 const h=harness(async path=>path.endsWith('/tickets')?{ticket:'t'}:{desktop:{id:'d'}});await h.ui.connect();h.sockets[0].onopen();h.rfbs[0].events.completeframe({detail:{width:720,height:1280}});let complete;h.ui.frame.canvas.toBlob=cb=>{complete=cb};const exportPending=h.ui.screenshot();h.ui.disconnect();complete({});await exportPending;assert.equal(h.downloads.length,0);
});

test('rotation clears pending export and creates a new signed landscape session',async()=>{
 const calls=[];let count=0;const h=harness(async(path,method,body)=>{calls.push({path,method,body});if(method==='DELETE')return {};if(path.endsWith('/tickets'))return {ticket:'t'};count++;return {desktop:{id:'d'+count,discovery:{policy_id:count===1?'android-rfb3.8-raw-v1':'android-rfb3.8-raw-landscape-v1',width:count===1?720:1280,height:count===1?1280:720}}}});
 await h.ui.connect();h.sockets[0].onopen();h.rfbs[0].events.completeframe({detail:{width:720,height:1280}});let finish;h.ui.frame.canvas.toBlob=cb=>{finish=cb};const pending=h.ui.screenshot();await h.ui.orientationChange({orientation:'landscape',ready:false});finish({});await pending;assert.equal(h.downloads.length,0);assert.equal(h.ui.frame,null);assert.equal(h.element('desktop-connect').disabled,true);
 await h.ui.orientationChange({orientation:'landscape',ready:true});await h.ui.connect();assert.equal(calls.filter(c=>c.path.endsWith('/desktops'))[1].body.orientation,'landscape');assert.equal(h.ui.id,'d2');h.element('desktop-screen').querySelector=()=>({width:1280,height:720});h.sockets[1].onopen();h.rfbs[1].events.completeframe({detail:{width:720,height:1280}});assert.equal(h.ui.frame,null);h.rfbs[1].events.completeframe({detail:{width:1280,height:720}});assert.equal(h.ui.frame.canvas.width,1280);
});
test('unconfirmed prior-session closure blocks rotation handoff',async()=>{
 const h=harness(async(path,method)=>{if(method==='DELETE')throw Error('lost');return path.endsWith('/tickets')?{ticket:'t'}:{desktop:{id:'d'}}});await h.ui.connect();await assert.rejects(h.ui.orientationChange({orientation:'landscape',ready:false}),/closure/);assert.equal(h.ui.rotationBlocked,true);assert.equal(h.ui.frame,null);assert.equal(h.ui.id,'d');
});
test('explicit close recovers failed pre-rotation closure without claiming rotation',async()=>{
 let fail=true;const calls=[];const h=harness(async(path,method,body)=>{calls.push({path,method,body});if(method==='DELETE'&&fail)throw Error('lost');return path.endsWith('/tickets')?{ticket:'t'}:{desktop:{id:'d'}}});
 await h.ui.connect();await assert.rejects(h.ui.orientationChange({orientation:'landscape',ready:false}),/closure/);
 assert.equal(h.ui.rotationPending,false);assert.equal(h.ui.orientation,'portrait');fail=false;await h.ui.close();
 assert.equal(h.ui.rotationBlocked,false);assert.equal(h.element('desktop-connect').disabled,false);await h.ui.connect();assert.equal(calls.filter(c=>c.path.endsWith('/desktops')).length,2);assert.equal(calls.filter(c=>c.path.endsWith('/desktops'))[1].body.orientation,undefined);
});
test('concurrent orientation selection cannot overtake a pending close or rotation',async()=>{
 let finish;let deletes=0;const h=harness(async(path,method)=>{if(method==='DELETE'){deletes++;return new Promise(r=>finish=r)}return path.endsWith('/tickets')?{ticket:'t'}:{desktop:{id:'d'}}});
 await h.ui.connect();const changing=h.ui.orientationChange({orientation:'landscape',ready:false});
 assert.equal(h.element('desktop-orientation').disabled,true);
 await assert.rejects(h.ui.orientationChange({orientation:'portrait',ready:true},{selection:true}),/Resolve/);
 assert.equal(deletes,1);finish({});await changing;
 assert.equal(h.ui.rotationPending,true);await assert.rejects(h.ui.orientationChange({orientation:'portrait',ready:true},{selection:true}),/Resolve/);
 assert.equal(h.ui.rotationBlocked,true);assert.equal(h.ui.orientation,'landscape');
 // Explicit closure must not erase a genuine uncertain rotation fence.
 h.ui.id='still-owned';let closed;h.ui.api=async()=>{closed=true;return {}};await h.ui.close();assert.equal(closed,true);assert.equal(h.ui.rotationBlocked,true);
 await h.ui.orientationChange({orientation:'landscape',ready:true});assert.equal(h.ui.rotationBlocked,false);assert.equal(h.element('desktop-connect').disabled,false);
});
test('desktop ticket retries only node_relay_reconnecting and boundedly',async()=>{
 const run=async(failures,error)=>{
  const elements=new Map(),sockets=[],waits=[];let tickets=0;
  const element=id=>{if(!elements.has(id))elements.set(id,{textContent:'',disabled:false,addEventListener(){},removeEventListener(){},replaceChildren(){},querySelector(){return null;}});return elements.get(id);};
  class Socket{constructor(url){this.url=url;sockets.push(this);}send(){}close(){}}
  const window={};vm.runInNewContext(source,{window,document:{},URL:{},RFB:class{},WebSocket:Socket,crypto:{randomUUID:()=> 'k'},location:{protocol:'https:',host:'cloud.test'},setTimeout:(fn,ms)=>{if(ms<15000){waits.push(ms);Promise.resolve().then(fn);}return 1;},clearTimeout(){}});
  const ui=new window.AgentsDesktopUI({element,api:async path=>{if(!path.endsWith('/tickets'))return {desktop:{id:'d'}};tickets++;if(failures-->0)throw error();return {ticket:'t'};},project:'p',machine:'m',mode:'view'});
  await ui.connect();return {tickets,sockets,waits,status:element('desktop-status').textContent};
 };
 const reconnecting=()=>Object.assign(Error('node_relay_reconnecting'),{status:503,retryAfter:'1'});
 let r=await run(1,reconnecting);assert.equal(r.tickets,2);assert.equal(r.sockets.length,1);assert.deepEqual(r.waits,[1000]);
 r=await run(5,reconnecting);assert.equal(r.tickets,3);assert.equal(r.sockets.length,0);assert.deepEqual(r.waits,[1000,2000]);
 r=await run(5,()=>Object.assign(Error('desktop_unavailable'),{status:503}));assert.equal(r.tickets,1);assert.equal(r.sockets.length,0);
});
