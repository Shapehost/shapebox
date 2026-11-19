import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import vm from 'node:vm';
const source=readFileSync(new URL('./desktop_ui.js',import.meta.url),'utf8').replace(/^import .*;\n/,'').replace('export class DesktopUI','class DesktopUI');
function harness(api,{deferAttach=false}={}){
 const elements=new Map(),sockets=[],rfbs=[],downloads=[];
 const document={createElement:tag=>tag==='canvas'?{width:0,height:0,getContext:()=>({drawImage(){}}),toBlob:cb=>cb({})}:{click(){downloads.push(this.download);}}};
 const URL={createObjectURL:()=>'blob:test',revokeObjectURL(){}};
 const element=id=>{if(!elements.has(id))elements.set(id,{textContent:'',disabled:false,addEventListener(){},removeEventListener(){},replaceChildren(){},querySelector(){return {width:720,height:1280};}});return elements.get(id);};
 // Browser dispatch order: listeners and event handler attributes run in
 // registration order; an attribute keeps the position of its first non-null
 // assignment, and assigning null removes it.
 class Socket{constructor(url,protocol){this.url=url;this.protocol=protocol;this.sent=[];this.order={open:[],close:[],error:[]};this.attrs={};sockets.push(this);}addEventListener(type,fn){this.order[type].push(fn);}send(v){this.sent.push(v);}close(){this.closed=true;}
  attr(type,fn){const i=this.order[type].indexOf(type);this.attrs[type]=fn??null;if(fn==null&&i>=0)this.order[type].splice(i,1);else if(fn!=null&&i<0)this.order[type].push(type);}
  fire(type,event={}){for(const x of [...this.order[type]]){if(typeof x==='string')this.attrs[type]?.(event);else x(event);}}}
 for(const type of ['open','close','error'])Object.defineProperty(Socket.prototype,'on'+type,{get(){return this.attrs[type]??null;},set(fn){this.attr(type,fn);}});
 // noVNC Websock.attach replaces the channel's handlers; its close handler
 // reports the close as an RFB disconnect event. deferAttach models the
 // window before noVNC attaches (it attaches from a timer after construction).
 class RFB{constructor(target,socket){this.socket=socket;this.events={};rfbs.push(this);if(!deferAttach)this.attach();}attach(){this.socket.onclose=()=>this.events.disconnect?.();this.socket.onerror=()=>{};}addEventListener(type,fn){this.events[type]=fn;}disconnect(){this.disconnected=true;this.socket.close();}}
 let clock=1e12;const Date={now:()=>clock};
 const timers=[];
 const window={};vm.runInNewContext(source,{window,document,URL,RFB,WebSocket:Socket,crypto:{randomUUID:()=> 'request-key'},location:{protocol:'https:',host:'cloud.test'},Date,setTimeout:(fn,ms)=>{timers.push({fn,ms,live:true});return timers.length;},clearTimeout(id){if(timers[id-1])timers[id-1].live=false;}});
 return {ui:new window.AgentsDesktopUI({element,api,project:'p',machine:'m',mode:'view'}),sockets,rfbs,element,downloads,timers,advance:ms=>{clock+=ms;}};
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
test('desktop ticket retries only node_relay_reconnecting or node_relay_timeout, boundedly',async()=>{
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
 // A live but busy node: the same bounded retry, paced by its Retry-After.
 const timeout=()=>Object.assign(Error('node_relay_timeout'),{status:503,retryAfter:'2'});
 r=await run(1,timeout);assert.equal(r.tickets,2);assert.equal(r.sockets.length,1);assert.deepEqual(r.waits,[2000]);
 r=await run(5,timeout);assert.equal(r.tickets,3);assert.equal(r.sockets.length,0);assert.deepEqual(r.waits,[2000,4000]);
 r=await run(5,()=>Object.assign(Error('node_relay_timeout'),{status:409}));assert.equal(r.tickets,1);
});
test('node_timeout names a busy host and waits for an explicit Connect',async()=>{
 const h=harness(async path=>path.endsWith('/tickets')?{ticket:'t'}:{desktop:{id:'d'}});
 await refusedAfterOpen(h,{code:4504,reason:'node_timeout'});
 assert.match(h.element('desktop-status').textContent,/busy and did not answer in time; its other streams continue/);
 assert.equal(pendingRetries(h).length,0);assert.equal(h.element('desktop-connect').disabled,false);
});

// Typed close reasons (stream_close.go, docs/operator/stream-close-reasons.md).
const codes=Object.fromEntries([...source.match(/STREAM_CLOSE_CODES=Object\.freeze\(\{([^}]*)\}\)/)[1].matchAll(/(\w+):(\d+)/g)].map(m=>[m[1],Number(m[2])]));
const GENERIC='Disconnected. Reconnect checks this session again.';
const flush=()=>new Promise(r=>setImmediate(r));
const pendingRetries=h=>h.timers.filter(t=>t.live&&t.ms===7000);
async function refusedAfterOpen(h,event){
 await h.ui.connect();const socket=h.sockets.at(-1);socket.onopen();
 // noVNC owns onclose once RFB attaches; it reports the close as a disconnect.
 socket.fire('close',event);
 return socket;
}
test('the close-code table is the documented set',()=>{
 assert.deepEqual(codes,{session_ended:4000,idle_timeout:4001,invalid_message:4002,relay_ended:4003,unauthorized:4401,revoked:4403,attachment_busy:4409,ticket_expired:4410,ticket_used:4411,generation_mismatch:4412,session_unavailable:4422,capacity:4429,server_error:4500,node_unavailable:4503,node_timeout:4504,server_shutdown:1001});
});
test('attachment_busy names the cause and retries exactly once with a new ticket',async()=>{
 const calls=[];const h=harness(async path=>{calls.push(path);return path.endsWith('/tickets')?{ticket:'t'}:{desktop:{id:'d'}};});
 await refusedAfterOpen(h,{code:4409,reason:'attachment_busy'});
 assert.match(h.element('desktop-status').textContent,/^Another desktop session is attached to this machine\..*Retrying once/);
 assert.equal(h.ui.socket,null);const retries=pendingRetries(h);assert.equal(retries.length,1);
 retries[0].live=false;retries[0].fn();await flush();
 assert.equal(h.sockets.length,2);assert.equal(calls.filter(p=>p.endsWith('/tickets')).length,2);
 h.sockets[1].onopen();h.sockets[1].fire('close',{code:4409,reason:'attachment_busy'});
 assert.equal(h.element('desktop-status').textContent,'Another desktop session is attached to this machine. Disconnect it, then reconnect.');
 assert.equal(pendingRetries(h).length,0,'second busy refusal must not schedule another attempt');
 assert.equal(h.element('desktop-connect').disabled,false);
});
test('an explicit Connect restores the busy retry budget and Disconnect cancels a pending retry',async()=>{
 const h=harness(async path=>path.endsWith('/tickets')?{ticket:'t'}:{desktop:{id:'d'}});
 await refusedAfterOpen(h,{code:4409,reason:'attachment_busy'});assert.equal(pendingRetries(h).length,1);
 h.ui.disconnect();assert.equal(pendingRetries(h).length,0);
 h.advance(31000);
 await refusedAfterOpen(h,{code:4409,reason:'attachment_busy'});assert.equal(pendingRetries(h).length,1,'explicit connect gets its own single retry');
});
// The pinned M3 adapter (scripts/lab/persistent_workflow_browser.mjs, #435/#436)
// retries a busy refusal itself after 5 s, or, when an earlier refused ticket
// of the session is still live, only after that ticket expired (+1 s). A
// dashboard retry in that window would be the session's third unconsumed
// ticket (quota_exceeded) or would attach before the adapter's click.
test('no automatic retry while an earlier busy-refused ticket may still be live',async()=>{
 const calls=[];const h=harness(async path=>{calls.push(path);return path.endsWith('/tickets')?{ticket:'t'}:{desktop:{id:'d'}};});
 await refusedAfterOpen(h,{code:4409,reason:'attachment_busy'});assert.equal(pendingRetries(h).length,1);
 h.advance(5000);await h.ui.connect();assert.equal(pendingRetries(h).length,0,'explicit Connect cancels the pending retry');
 h.sockets.at(-1).onopen();h.sockets.at(-1).fire('close',{code:4409,reason:'attachment_busy'});
 assert.equal(pendingRetries(h).length,0,'a third ticket is never issued automatically');
 assert.equal(h.element('desktop-status').textContent,'Another desktop session is attached to this machine. Disconnect it, then reconnect.');
 h.advance(30999);await refusedAfterOpen(h,{code:4409,reason:'attachment_busy'});assert.equal(pendingRetries(h).length,0,'the second refused ticket may still be live');
 h.advance(31000);await refusedAfterOpen(h,{code:4409,reason:'attachment_busy'});assert.equal(pendingRetries(h).length,1,'retry resumes once earlier refused tickets expired');
 assert.equal(calls.filter(p=>p.endsWith('/tickets')).length,4);
});
test('the socket handlers the pinned M3 adapter asserts are unchanged',()=>{
 // scripts/lab/persistent_workflow_browser_signals_test.mjs (pinned) reads these exact lines.
 assert(source.includes("socket.onerror=()=>{if(this.socket===socket){this.disconnect();this.state('Desktop connection unavailable.');}};"));
 assert(source.includes("socket.onclose=()=>{if(this.socket===socket){this.disconnect();this.state('Disconnected. Reconnect checks this session again.');}};"));
 assert(source.includes("this.el('desktop-connect').disabled=this.busy||!!this.socket||this.rotationBlocked;"));
});
for(const reason of ['unauthorized','revoked','ticket_used','ticket_expired','session_ended','generation_mismatch','server_shutdown']){
 test(`${reason} is shown and never retried automatically`,async()=>{
  const calls=[];const h=harness(async path=>{calls.push(path);return path.endsWith('/tickets')?{ticket:'t'}:{desktop:{id:'d'}};});
  await refusedAfterOpen(h,{code:codes[reason],reason});
  const text=h.element('desktop-status').textContent;
  assert.notEqual(text,GENERIC);assert.doesNotMatch(text,/Retrying/);
  assert.equal(pendingRetries(h).length,0);assert.equal(h.sockets.length,1);assert.equal(calls.filter(p=>p.endsWith('/tickets')).length,1);
 });
}
test('every documented reason has its own message; a reason with the wrong code is untyped',async()=>{
 const seen=new Set();
 for(const [reason,code] of Object.entries(codes)){
  const h=harness(async path=>path.endsWith('/tickets')?{ticket:'t'}:{desktop:{id:'d'}});
  await refusedAfterOpen(h,{code,reason});const text=h.element('desktop-status').textContent;
  assert.notEqual(text,GENERIC,reason);seen.add(text.replace(/ Retrying once.*/,''));
 }
 assert.equal(seen.size,Object.keys(codes).length,'messages are distinct');
 for(const event of [{code:1000,reason:'attachment_busy'},{code:4409,reason:'busy'},{code:4401,reason:'revoked'},{code:1006,reason:''}]){
  const h=harness(async path=>path.endsWith('/tickets')?{ticket:'t'}:{desktop:{id:'d'}});
  await refusedAfterOpen(h,event);assert.equal(h.element('desktop-status').textContent,GENERIC);assert.equal(pendingRetries(h).length,0);
 }
});
test('a typed close before noVNC attaches is reported from the socket close',async()=>{
 const h=harness(async path=>path.endsWith('/tickets')?{ticket:'t'}:{desktop:{id:'d'}},{deferAttach:true});
 await h.ui.connect();h.sockets[0].onopen();h.sockets[0].fire('close',{code:4401,reason:'unauthorized'});
 assert.equal(h.element('desktop-status').textContent,'Desktop access is not authorized. Sign in again or ask a project owner for access.');
 assert.equal(h.ui.socket,null);
 await h.ui.connect();h.sockets[1].onopen();h.sockets[1].fire('close',{code:4409,reason:'attachment_busy'});
 assert.match(h.element('desktop-status').textContent,/^Another desktop session.*Retrying once/);assert.equal(pendingRetries(h).length,1,'handled once');
 h.rfbs[1].attach();h.sockets[1].fire('close',{code:4409,reason:'attachment_busy'});assert.equal(pendingRetries(h).length,1,'a late noVNC close of the old socket is ignored');
});
test('an upgrade refused over HTTP is reported as refused before open',async()=>{
 const h=harness(async path=>path.endsWith('/tickets')?{ticket:'t'}:{desktop:{id:'d'}});
 // A refused upgrade fires error, then close 1006, without open.
 await h.ui.connect();h.sockets[0].fire('error');h.sockets[0].fire('close',{code:1006,reason:''});
 assert.match(h.element('desktop-status').textContent,/refused the connection before it opened/);assert.equal(pendingRetries(h).length,0);
 // After noVNC attached, a transport failure is its disconnect: the generic message.
 await h.ui.connect();h.sockets[1].onopen();h.sockets[1].fire('error');h.sockets[1].fire('close',{code:1006,reason:''});
 assert.equal(h.element('desktop-status').textContent,GENERIC);
 // Before noVNC attached, the panel's own error handler reports it.
 const d=harness(async path=>path.endsWith('/tickets')?{ticket:'t'}:{desktop:{id:'d'}},{deferAttach:true});
 await d.ui.connect();d.sockets[0].onopen();d.sockets[0].fire('error');d.sockets[0].fire('close',{code:1006,reason:''});
 assert.equal(d.element('desktop-status').textContent,'Desktop connection unavailable.');
});
test('an explicit Connect during the busy wait preempts the automatic retry',async()=>{
 const calls=[];const h=harness(async path=>{calls.push(path);return path.endsWith('/tickets')?{ticket:'t'}:{desktop:{id:'d'}};});
 await refusedAfterOpen(h,{code:4409,reason:'attachment_busy'});const pending=pendingRetries(h);assert.equal(pending.length,1);
 assert.equal(h.element('desktop-connect').disabled,false,'Connect stays available during the wait');
 await h.ui.connect();assert.equal(pending[0].live,false,'explicit Connect cancels the pending retry');
 assert.equal(h.sockets.length,2);assert.equal(calls.filter(p=>p.endsWith('/tickets')).length,2,'no extra ticket beyond the explicit attempt');
});
