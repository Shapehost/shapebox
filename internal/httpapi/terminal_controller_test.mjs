import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import {readFileSync} from 'node:fs';
const source=readFileSync(new URL('./terminal_controller.js',import.meta.url),'utf8');
const id='a'.repeat(32),epoch='b'.repeat(32);
function fixture(){
 const sockets=[],states=[],writes=[],gaps=[],timers=new Map();let tid=0,creates=0,tickets=0,encodes=0;
 let now=0;
 const sandbox={Date:{now:()=>now},TextEncoder:class {encode(text){encodes++;return new TextEncoder().encode(text);}},Uint8Array,atob,btoa,crypto:{randomUUID:()=> 'create-key'},setTimeout:(f,ms)=>{timers.set(++tid,{f,ms});return tid;},clearTimeout:n=>timers.delete(n)};
 vm.createContext(sandbox);vm.runInContext(source,sandbox);
 const api={create:async()=>{creates++;return {terminal:{id}};},ticket:async()=>{tickets++;return {ticket:'T'.repeat(43)};},socketURL:()=> 'wss://example.test/attach'};
 const c=new sandbox.AgentsTerminalController({api,socketFactory:(url,protocol)=>{const ws={url,protocol,sent:[],send(raw){this.sent.push(JSON.parse(raw));},close(){this.closed=true;}};sockets.push(ws);return ws;},render:{state:s=>states.push(s),gap:g=>gaps.push(g),write:(bytes,done)=>writes.push({bytes,done})},timers:sandbox});
 const reply=(changes={})=>sockets.at(-1).onmessage({data:JSON.stringify({version:1,session_id:id,agent_epoch:epoch,request_sha256:'c'.repeat(64),status:'running',next_sequence:1,first_offset:0,next_offset:0,...changes})});
 const open=async()=>{await c.connect({project:'1'.repeat(32),machine:'2'.repeat(32)});sockets.at(-1).onopen();reply();};
 return {c,api,sockets,states,writes,gaps,timers,reply,open,advance:ms=>{now+=ms;},get encodes(){return encodes;},get creates(){return creates;},get tickets(){return tickets;}};
}
test('one frame, renderer acknowledgement controls cursor, empty reads paced',async()=>{
 const a=fixture();await a.open();const ws=a.sockets[0];assert.equal(ws.sent.at(-1).op,'read');
 a.reply({data:btoa('abc'),next_offset:3});assert.equal(a.c.cursor,0);const n=ws.sent.length;assert.equal(a.writes.length,1);assert.deepEqual([...a.writes[0].bytes],[97,98,99]);assert.equal(ws.sent.length,n);
 a.writes[0].done();assert.equal(a.c.cursor,3);assert.equal(ws.sent.at(-1).cursor,3);a.writes[0].done();assert.equal(ws.sent.length,n+1);
 a.reply({next_offset:3});assert.equal(ws.sent.length,n+1);const timer=[...a.timers.values()].find(t=>t.ms===100);assert.ok(timer);timer.f();assert.equal(ws.sent.at(-1).cursor,3);
});
test('UTF8 chunks <=4KiB, input+resize explicit same sequence stream and queue bound',async()=>{
 const a=fixture();await a.open();assert.equal(a.c.input('🙂'.repeat(1500)),true);assert.equal(a.c.resize(40,100),true);assert.equal(a.c.resize(513,100),false);assert.equal(a.c.input('x'.repeat(32768)),false);
 a.reply();const ws=a.sockets[0],first=ws.sent.at(-1);assert.equal(first.op,'input');assert.equal(first.sequence,1);assert.equal(atob(first.data).length,4096);assert.equal(new TextDecoder('utf-8',{fatal:true}).decode(Uint8Array.from(atob(first.data),c=>c.charCodeAt(0))).length,2048);
 a.reply({next_sequence:2});const second=ws.sent.at(-1);assert.equal(second.sequence,2);assert.equal(atob(second.data).length,1904);
 a.reply({next_sequence:3});assert.equal(ws.sent.at(-1).op,'resize');assert.equal(ws.sent.at(-1).sequence,3);a.reply({next_sequence:4});assert.equal(a.c.queuedBytes,0);
});
test('explicit reconnect retains exact mutation only after same epoch open proof',async()=>{
 const a=fixture();await a.open();a.c.input('side effect');a.reply();const mutation=JSON.stringify(a.sockets[0].sent.at(-1));a.sockets[0].onclose();assert.equal(a.c.status,'uncertain');assert.equal(a.creates,1);assert.equal(a.tickets,1);
 await a.c.reconnect();const ws=a.sockets[1];ws.onopen();a.reply({next_sequence:2});assert.equal(JSON.stringify(ws.sent.at(-1)),mutation);assert.equal(a.creates,1);assert.equal(a.tickets,2);
 a.reply({next_sequence:2});assert.equal(a.c.pendingMutation,null);assert.equal(ws.sent.at(-1).op,'read');
});
test('unknown freezes mutations and does not automatically reconnect or resequence',async()=>{
 const a=fixture();await a.open();a.c.input('once');a.reply();a.reply({status:'unknown',error_code:'outcome_unknown',next_sequence:0});assert.equal(a.c.status,'uncertain');assert.equal(a.tickets,1);assert.equal(a.c.input('more'),false);assert.equal(a.c.pendingMutation.frame.sequence,1);
 await a.c.reconnect();a.sockets.at(-1).onopen();a.reply({next_sequence:4});assert.equal(a.c.status,'uncertain');assert.equal(a.sockets.at(-1).sent.length,1);assert.equal(a.creates,1);
});
test('changed epoch, authorization loss and disposal never reopen another shell',async()=>{
 const a=fixture();await a.open();a.c.disconnect();await a.c.reconnect();a.sockets.at(-1).onopen();a.reply({agent_epoch:'d'.repeat(32)});assert.equal(a.c.status,'error');assert.equal(a.creates,1);
 a.api.ticket=async()=>{throw Error('revoked')};await a.c.reconnect();assert.equal(a.c.status,'error');assert.equal(a.sockets.length,2);a.c.dispose();assert.equal(await a.c.reconnect(),false);
});
test('gap is visible, malformed read cannot advance cursor',async()=>{
 const a=fixture();await a.open();a.reply({status:'gap',error_code:'output_gap',first_offset:50,next_offset:50});assert.equal(a.gaps.length,1);assert.equal(a.c.cursor,50);assert.equal(a.sockets[0].sent.at(-1).cursor,50);
 a.reply({first_offset:50,next_offset:55,data:btoa('abc')});assert.equal(a.c.status,'error');assert.equal(a.c.cursor,50);
});
test('explicit close waits for pending read and confirms closed result',async()=>{
 const a=fixture();await a.open();a.c.close();assert.equal(a.sockets[0].sent.at(-1).op,'read');a.reply();assert.equal(a.sockets[0].sent.at(-1).op,'close');a.reply({status:'closed',closed:true});assert.equal(a.c.status,'closed');assert.equal(await a.c.reconnect(),false);
});
test('stale renderer and ticket completion callbacks cannot revive disposed controller',async()=>{
 const a=fixture();await a.open();a.reply({data:btoa('abc'),next_offset:3});a.c.dispose();a.writes[0].done();assert.equal(a.c.cursor,0);assert.equal(a.timers.size,0);
 const b=fixture();let resolve;b.api.ticket=()=>new Promise(r=>{resolve=r});const pending=b.c.connect({project:'1'.repeat(32),machine:'2'.repeat(32)});await new Promise(r=>setImmediate(r));b.c.dispose();resolve({ticket:'T'.repeat(43)});await pending;assert.equal(b.sockets.length,0);
});
test('resize storms coalesce and disconnect visibly discards unsent paste',async()=>{
 const a=fixture();await a.open();for(let i=0;i<200;i++)assert.equal(a.c.resize(24,80+i),true);assert.equal(a.c.queue.length,1);assert.equal(a.c.queue[0].cols,279);
 a.c.input('queued paste');a.c.disconnect();assert.equal(a.c.queue.length,0);assert.equal(a.c.queuedBytes,0);assert.match(a.states.at(-1).message,/discarded/);
 await a.c.reconnect();a.sockets.at(-1).onopen();a.reply();assert.equal(a.sockets.at(-1).sent.at(-1).op,'read');
});
test('disconnect preserves only the in-flight batch and discards unsent input',async()=>{
 const a=fixture();await a.open();a.c.input('x');a.reply();const pending=JSON.stringify(a.c.pendingMutation.frame);a.c.input('later');a.c.disconnect();assert.equal(a.c.queue.length,0);assert.equal(a.c.queuedBytes,1);
 await a.c.reconnect();a.sockets.at(-1).onopen();a.reply();assert.equal(JSON.stringify(a.sockets.at(-1).sent.at(-1)),pending);a.reply({next_sequence:2});assert.equal(a.sockets.at(-1).sent.at(-1).op,'read');
});
test('exit status stays visible and a stalled renderer expires without cursor advancement',async()=>{
 const a=fixture();await a.open();a.reply({status:'exited',exit_code:7});assert.equal(a.c.status,'closed');assert.match(a.states.at(-1).message,/status 7/);
 const b=fixture();await b.open();b.reply({data:btoa('blocked'),next_offset:7});const timeout=[...b.timers.values()].find(t=>t.ms===15000);assert.ok(timeout);timeout.f();assert.equal(b.c.status,'error');assert.equal(b.c.cursor,0);b.writes[0].done();assert.equal(b.c.cursor,0);
});

test('oversized paste rejects before allocating encoded bytes including remaining capacity',async()=>{
 const a=fixture();await a.open();let before=a.encodes;assert.equal(a.c.input('x'.repeat(1024*1024)),false);assert.equal(a.encodes,before);assert.match(a.states.at(-1).message,/queue is full/);
 assert.equal(a.c.input('x'.repeat(32000)),true);before=a.encodes;assert.equal(a.c.input('y'.repeat(769)),false);assert.equal(a.encodes,before);assert.match(a.states.at(-1).message,/queue is full/);assert.equal(a.c.queuedBytes,32000);
});
test('a duplicate response during rendering is rejected without a second render',async()=>{
 const a=fixture();await a.open();a.reply({data:btoa('abc'),next_offset:3});a.reply({data:btoa('abc'),next_offset:3});assert.equal(a.c.status,'error');assert.equal(a.writes.length,1);a.writes[0].done();assert.equal(a.c.cursor,0);
});
test('lost create response retries immutable key and spec, changed target rejected',async()=>{
 const a=fixture(),calls=[];let first=true;a.api.create=async(...args)=>{calls.push(JSON.stringify(args));if(first){first=false;throw Error('response lost after commit');}return {terminal:{id}};};
 const options={project:'1'.repeat(32),machine:'2'.repeat(32),openSpec:{rows:30,cols:90,idle_timeout_ms:30000,max_lifetime_ms:60000}};
 assert.equal(await a.c.connect(options),false);assert.equal(a.states.at(-1).creationPending,true);assert.match(a.states.at(-1).message,/same request/);
 assert.equal(await a.c.connect({...options,machine:'3'.repeat(32)}),false);assert.equal(await a.c.connect({...options,openSpec:{...options.openSpec,cols:91}}),false);assert.equal(await a.c.connect({...options,key:'different'}),false);assert.equal(calls.length,1);
 assert.equal(await a.c.connect({project:options.project,machine:options.machine}),true);assert.equal(calls.length,2);assert.equal(calls[1],calls[0]);assert.equal(a.c.terminalID,id);assert.equal(a.c.pendingCreate,null);
});
test('disconnect during create preserves exact retry and ignores stale response callbacks',async()=>{
 const a=fixture(),calls=[];let firstResolve;a.api.create=(...args)=>{calls.push(JSON.stringify(args));if(calls.length===1)return new Promise(resolve=>{firstResolve=resolve});return Promise.resolve({terminal:{id}});};
 const options={project:'1'.repeat(32),machine:'2'.repeat(32)};
 const first=a.c.connect(options);a.c.disconnect();assert.equal(a.states.at(-1).creationPending,true);
 assert.equal(await a.c.connect(options),true);assert.equal(calls[1],calls[0]);assert.equal(a.sockets.length,1);
 firstResolve({terminal:{id:'f'.repeat(32)}});await first;assert.equal(a.c.terminalID,id);assert.equal(a.sockets.length,1);
});

test('adjacent unsent keystrokes batch behind read and pending mutation without changing retry bytes',async()=>{
 const a=fixture();await a.open();a.c.input('a');a.c.input('b');assert.equal(a.c.queue.length,1);a.reply();const ws=a.sockets[0];assert.equal(atob(ws.sent.at(-1).data),'ab');const pending=JSON.stringify(a.c.pendingMutation.frame);
 a.c.input('c');a.c.input('d');assert.equal(a.c.queue.length,1);assert.equal(JSON.stringify(a.c.pendingMutation.frame),pending);a.reply({next_sequence:2});assert.equal(atob(ws.sent.at(-1).data),'cd');assert.equal(ws.sent.at(-1).sequence,2);
});
test('input coalescing respects resize and 4KiB UTF8 boundaries and 128-byte paste',async()=>{
 const a=fixture();await a.open();a.c.input('a');a.c.resize(40,100);a.c.input('b');assert.deepEqual(a.c.queue.map(x=>x.op).join(','),'input,resize,input');
 a.reply();assert.equal(atob(a.sockets[0].sent.at(-1).data),'a');a.reply({next_sequence:2});assert.equal(a.sockets[0].sent.at(-1).op,'resize');a.reply({next_sequence:3});assert.equal(atob(a.sockets[0].sent.at(-1).data),'b');
 const b=fixture();await b.open();b.c.input('🙂'.repeat(1023));b.c.input('🙂');b.c.input('x');assert.equal(b.c.queue.length,2);assert.equal(b.c.queue[0].bytes,4096);assert.equal(b.c.queue[1].bytes,1);
 const c=fixture();await c.open();const paste='p'.repeat(128);c.c.input(paste);c.reply();assert.equal(atob(c.sockets[0].sent.at(-1).data),paste);
});
test('confirmed ended initial reconnect discards pending mutation without replay or automatic shell',async()=>{
 for(const status of ['closed','exited']){
 const a=fixture();await a.open();a.c.input('must not repeat');a.reply();a.c.disconnect();await a.c.reconnect();const ws=a.sockets.at(-1);ws.onopen();a.reply({status,closed:true,...(status==='exited'?{exit_code:9}:{})});
 assert.equal(a.c.status,'closed');assert.equal(a.c.pendingMutation,null);assert.equal(a.c.queuedBytes,0);assert.equal(ws.sent.length,1);assert.equal(a.creates,1);assert.equal(await a.c.reconnect(),false);assert.equal(a.c.input('new'),false);
 assert.match(a.states.at(-1).message,status==='exited'?/status 9/:/cause is not reported/);
 }
});
test('unknown transport and wrong-epoch ended reply never claim confirmed closure',async()=>{
 for(const kind of ['unknown','transport','epoch','bytes']){
 const a=fixture();await a.open();a.c.input('pending');a.reply();a.c.disconnect();await a.c.reconnect();const ws=a.sockets.at(-1);ws.onopen();
 if(kind==='transport')ws.onclose();else if(kind==='unknown')a.reply({status:'unknown',error_code:'outcome_unknown',next_sequence:0});else a.reply({status:'closed',closed:true,...(kind==='epoch'?{agent_epoch:'f'.repeat(32)}:{data:btoa('unexpected')})});
 assert.notEqual(a.c.status,'closed');assert.ok(a.c.pendingMutation);assert.equal(ws.sent.length,1);assert.equal(a.creates,1);
 }
});
test('disconnect explains actual configured idle boundary without diagnosing shell expiry',async()=>{
 const a=fixture();await a.open();a.c.disconnect();assert.match(a.states.at(-1).message,/60 seconds/);assert.match(a.states.at(-1).message,/unconfirmed/);assert.doesNotMatch(a.states.at(-1).message,/has expired/);
});

test('terminal wake waits for current runtime then reissues identical admission before ticket',async()=>{
 const a=fixture(), calls=[];let n=0;
 a.api.create=async(...args)=>{calls.push(args);return ++n===1?{status:'resuming'}:{terminal:{id}}};
 a.api.waitRunning=async(p,m,current)=>{assert.equal(a.tickets,0);assert.ok(current());return true};
 assert.equal(await a.c.connect({project:'1'.repeat(32),machine:'2'.repeat(32)}),true);
 assert.deepEqual(calls[0],calls[1]);assert.equal(a.tickets,1);
});
test('terminal wake disposal and refusal never create a replacement session or ticket',async()=>{
 const a=fixture();let finish,n=0;
 a.api.create=async()=>{n++;return {status:'resuming'}};
 a.api.waitRunning=()=>new Promise(r=>finish=r);
 const pending=a.c.connect({project:'1'.repeat(32),machine:'2'.repeat(32)});
 await new Promise(r=>setImmediate(r));a.c.dispose();finish(true);assert.equal(await pending,false);assert.equal(n,1);assert.equal(a.tickets,0);
 for(const reason of ['resume_required','capacity_unavailable']){
  const b=fixture();b.api.create=async()=>{throw Error(reason)};
  assert.equal(await b.c.connect({project:'1'.repeat(32),machine:'2'.repeat(32)}),false);
  assert.equal(b.tickets,0);assert.match(b.states.at(-1).message,reason==='resume_required'?/Resume required/:/capacity/);
 }
});
test('ticket retries only node_relay_reconnecting, bounded, then attaches the same terminal',async()=>{
 const a=fixture();let failures=1;const reconnecting=()=>Object.assign(Error('node_relay_reconnecting'),{status:503,retryAfter:'1'});
 const ticket=a.api.ticket;let tickets=0;a.api.ticket=async(...v)=>{tickets++;if(failures-->0)throw reconnecting();return ticket(...v);};
 const pending=a.c.connect({project:'1'.repeat(32),machine:'2'.repeat(32)});await new Promise(r=>setImmediate(r));
 assert.equal(a.c.status,'connecting');assert.match(a.states.at(-1).message,/renewing/);assert.equal(a.sockets.length,0);
 const wait=[...a.timers.values()].find(t=>t.ms===1000);assert.ok(wait,'backoff uses Retry-After');wait.f();
 assert.equal(await pending,true);assert.equal(tickets,2);assert.equal(a.sockets.length,1);assert.equal(a.creates,1);
 const b=fixture();let calls=0;b.api.ticket=async()=>{calls++;throw reconnecting();};
 const bounded=b.c.connect({project:'1'.repeat(32),machine:'2'.repeat(32)});
 for(let i=0;i<2;i++){await new Promise(r=>setImmediate(r));const t=[...b.timers.values()].at(-1);b.timers.clear();t.f();}
 assert.equal(await bounded,false);assert.equal(calls,3);assert.equal(b.c.status,'error');assert.equal(b.sockets.length,0);
 const c=fixture();let other=0;c.api.ticket=async()=>{other++;throw Object.assign(Error('terminal_unavailable'),{status:503});};
 assert.equal(await c.c.connect({project:'1'.repeat(32),machine:'2'.repeat(32)}),false);assert.equal(other,1);
});
test('ticket retries node_relay_timeout (live but busy node) with its Retry-After',async()=>{
 const a=fixture();let failures=1;const ticket=a.api.ticket;let tickets=0;
 a.api.ticket=async(...v)=>{tickets++;if(failures-->0)throw Object.assign(Error('node_relay_timeout'),{status:503,retryAfter:'2'});return ticket(...v);};
 const pending=a.c.connect({project:'1'.repeat(32),machine:'2'.repeat(32)});await new Promise(r=>setImmediate(r));
 const wait=[...a.timers.values()].find(t=>t.ms===2000);assert.ok(wait,'backoff uses Retry-After');wait.f();
 assert.equal(await pending,true);assert.equal(tickets,2);assert.equal(a.sockets.length,1);
});

test('ticket failures reserve sign-in guidance for access errors and never expose raw details',async()=>{
 for(const status of [401,403,500,503,undefined]){
  const a=fixture();let calls=0;
  a.api.ticket=async()=>{calls++;throw Object.assign(Error('private-error-detail'),{status});};
  const pending=a.c.connect({project:'1'.repeat(32),machine:'2'.repeat(32)});
  await new Promise(r=>setImmediate(r));
  assert.equal(a.timers.size,0);
  assert.equal(await pending,false);
  assert.equal(calls,1);assert.equal(a.sockets.length,0);assert.equal(a.creates,1);
  assert.equal(a.c.terminalID,id);
  const message=a.states.at(-1).message;
  assert.doesNotMatch(JSON.stringify(a.states),/private-error-detail/);
  if(status===401||status===403)assert.match(message,/sign in|access|authoriz/i);
  else{
   assert.doesNotMatch(message,/sign in|authoriz/i);
   assert.match(message,/reconnect/i);
  }
 }
});

test('exhausted relay retries and terminal unavailability preserve input until explicit reconnect',async()=>{
 for(const code of ['node_relay_reconnecting','node_relay_timeout','terminal_unavailable']){
  const a=fixture();await a.open();a.c.input('once');a.reply();
  const original=a.sockets[0].sent.at(-1);
  assert.equal(original.op,'input');
  a.c.disconnect();
  const ticket=a.api.ticket,attempts=[];
  a.api.ticket=async(p,m,terminal)=>{attempts.push(terminal);throw Object.assign(Error(code),{status:503});};
  const pending=a.c.reconnect();
  const delays=code==='terminal_unavailable'?[]:[1000,2000];
  for(const ms of delays){
   await new Promise(r=>setImmediate(r));
   assert.equal(a.timers.size,1);
   const [key,timer]=a.timers.entries().next().value;
   assert.equal(timer.ms,ms);a.timers.delete(key);timer.f();
  }
  await new Promise(r=>setImmediate(r));
  assert.equal(a.timers.size,0);
  assert.equal(await pending,false);assert.equal(a.c.status,'uncertain');
  assert.deepEqual(attempts,Array(delays.length+1).fill(id));
  assert.equal(a.sockets.length,1);
  const message=a.states.at(-1).message;
  assert.doesNotMatch(message,/sign in|authoriz|node_relay|terminal_unavailable/i);
  assert.match(message,/reconnect/i);
  assert.match(message,/uncertain|may have completed|unconfirmed/i);
  a.api.ticket=ticket;assert.equal(await a.c.reconnect(),true);
  const ws=a.sockets.at(-1);ws.onopen();assert.equal(ws.sent.length,1);
  a.reply({next_sequence:2});
  assert.deepEqual(ws.sent.at(-1),original);assert.equal(a.creates,1);
 }
});

// Typed close reasons (stream_close.go, docs/operator/stream-close-reasons.md).
const closeCodes=Object.fromEntries([...source.match(/STREAM_CLOSE_CODES = Object\.freeze\(\{([^}]*)\}\)/)[1].matchAll(/(\w+):(\d+)/g)].map(m=>[m[1],Number(m[2])]));
const busyTimers=a=>[...a.timers.entries()].filter(([,t])=>t.ms===3000);
test('the terminal close-code table is the documented set',()=>{
 assert.deepEqual(closeCodes,{session_ended:4000,idle_timeout:4001,invalid_message:4002,relay_ended:4003,unauthorized:4401,revoked:4403,attachment_busy:4409,ticket_expired:4410,ticket_used:4411,generation_mismatch:4412,session_unavailable:4422,capacity:4429,server_error:4500,node_unavailable:4503,node_timeout:4504,server_shutdown:1001});
});
test('attachment_busy before the open proof retries exactly once and then reports the cause',async()=>{
 const a=fixture();await a.c.connect({project:'1'.repeat(32),machine:'2'.repeat(32)});a.sockets[0].onopen();
 a.sockets[0].onclose({code:4409,reason:'attachment_busy'});
 assert.equal(a.c.status,'connecting');assert.match(a.states.at(-1).message,/^Another browser tab or client is attached to this terminal\..*Retrying once/);
 const pending=busyTimers(a);assert.equal(pending.length,1);a.timers.delete(pending[0][0]);pending[0][1].f();await new Promise(r=>setImmediate(r));
 assert.equal(a.tickets,2);assert.equal(a.sockets.length,2);assert.equal(a.creates,1);
 a.sockets[1].onopen();a.sockets[1].onclose({code:4409,reason:'attachment_busy'});
 assert.equal(a.c.status,'disconnected');assert.match(a.states.at(-1).message,/tickets.*60 seconds.*shell may expire/);
 assert.equal(busyTimers(a).length,0);
 a.advance(60000);await a.c.reconnect();a.sockets.at(-1).onopen();a.sockets.at(-1).onclose({code:4409,reason:'attachment_busy'});assert.equal(busyTimers(a).length,1,'explicit reconnect after expiry restores the single retry');
 a.c.disconnect();assert.equal(busyTimers(a).length,0,'disconnect cancels the pending retry');
});
test('authorization, revocation and ended sessions are never retried automatically',async()=>{
 for(const [reason,status] of [['unauthorized','error'],['revoked','error'],['session_ended','closed'],['generation_mismatch','closed'],['ticket_used','disconnected'],['server_shutdown','disconnected']]){
  const a=fixture();await a.open();a.sockets[0].onclose({code:closeCodes[reason],reason});
  assert.equal(a.c.status,status,reason);assert.doesNotMatch(a.states.at(-1).message,/Retrying/);assert.equal(busyTimers(a).length,0,reason);assert.equal(a.tickets,1);
  if(status==='closed')assert.equal(await a.c.reconnect(),false);
 }
});
test('a typed close keeps an unconfirmed mutation uncertain',async()=>{
 const a=fixture();await a.open();a.c.input('side effect');a.reply();
 a.sockets[0].onclose({code:4401,reason:'unauthorized'});
 assert.equal(a.c.status,'uncertain');assert.match(a.states.at(-1).message,/^Terminal access is not authorized\..*mutation may have completed/);
 const b=fixture();await b.open();b.c.input('x');b.reply();b.sockets[0].onclose({code:4409,reason:'attachment_busy'});
 assert.equal(b.c.status,'uncertain');assert.equal(busyTimers(b).length,0,'no automatic retry with an unconfirmed mutation');
});
test('every documented reason has its own message; wrong code or unknown reason is untyped',async()=>{
 const seen=new Set();
 for(const [reason,code] of Object.entries(closeCodes)){const a=fixture();await a.open();a.sockets[0].onclose({code,reason});seen.add(a.states.at(-1).message.replace(/ Retrying once.*/,''));}
 assert.equal(seen.size,Object.keys(closeCodes).length);
 for(const event of [{code:1000,reason:'attachment_busy'},{code:4409,reason:'nope'},{code:1006,reason:''},undefined]){const a=fixture();await a.open();a.sockets[0].onclose(event);assert.equal(a.c.status,'disconnected');assert.match(a.states.at(-1).message,/^Disconnected; shell availability is unconfirmed/);}
});
test('an upgrade refused over HTTP is reported as refused before open',async()=>{
 const a=fixture();await a.c.connect({project:'1'.repeat(32),machine:'2'.repeat(32)});a.sockets[0].onerror();
 assert.equal(a.c.status,'error');assert.match(a.states.at(-1).message,/refused the connection before it opened/);
 const b=fixture();await b.open();b.sockets[0].onerror();assert.match(b.states.at(-1).message,/^Terminal transport failed/);
});
test('disconnect before the wake reply preserves explicit create retry',async()=>{
 const {api,c,sockets}=fixture(),request={project:id,machine:epoch};
 let resolve,waits=0;
 const create=api.create;
 api.create=()=>new Promise(done=>{resolve=done;});
 api.waitRunning=async()=>{waits++;return true;};
 const first=c.connect(request);
 c.disconnect();
 resolve({status:'resuming'});
 assert.equal(await first,false);
 assert.equal(c.status,'disconnected');
 assert.equal(waits,0);
 api.create=create;
 assert.equal(await c.connect(request),true);
 assert.equal(sockets.length,1);
});

test('ended output drains through renderer acknowledgements without queued mutations or close',async()=>{
 for(const closing of [false,true]){
  const a=fixture();await a.open();const ws=a.sockets[0];
  a.c.input('unsent');a.c.resize(30,90);if(closing)a.c.close();
  const exit={status:'exited',closed:true,exit_code:7};
  a.reply({...exit,data:btoa('abc'),next_offset:3});
  assert.equal(a.c.input('late'),false);assert.equal(a.c.resize(40,100),false);
  assert.equal(a.c.queuedBytes,0);assert.equal(a.c.queue.length,0);
  assert.equal(a.c.cursor,0);a.writes[0].done();
  assert.equal(ws.sent.at(-1).op,'read');assert.equal(ws.sent.at(-1).cursor,3);
  a.reply({...exit,data:btoa('def'),next_offset:6});a.writes[1].done();
  assert.equal(ws.sent.at(-1).op,'read');assert.equal(ws.sent.at(-1).cursor,6);
  a.reply({...exit,next_offset:6});
  assert.equal(a.c.status,'closed');assert.match(a.states.at(-1).message,/status 7/);
  assert.deepEqual(ws.sent.slice(1).map(f=>f.op),['read','read','read']);
  assert.equal(a.timers.size,0);assert.equal(a.c.pendingMutation,null);
 }
});

test('a close racing natural exit reports the exit code',async()=>{
 const a=fixture();await a.open();a.c.close();a.reply();
 assert.equal(a.sockets[0].sent.at(-1).op,'close');
 a.reply({status:'exited',closed:true,exit_code:9});
 assert.equal(a.c.status,'closed');assert.match(a.states.at(-1).message,/status 9/);
 assert.equal(a.timers.size,0);
});

test('output expiring during the final drain reports a gap and resumes read-only',async()=>{
 const a=fixture();await a.open();
 a.reply({status:'closed',closed:true,data:btoa('abc'),next_offset:3});a.writes[0].done();
 a.reply({status:'gap',closed:true,error_code:'output_gap',first_offset:20,next_offset:20});
 assert.equal(a.gaps.length,1);assert.equal(a.c.status,'draining');
 assert.equal(a.sockets[0].sent.at(-1).cursor,20);
 a.reply({status:'closed',closed:true,first_offset:20,next_offset:20});
 assert.equal(a.c.status,'closed');assert.equal(a.timers.size,0);
});

test('disconnect cancels a close queued behind a read before reconnect',async()=>{
 const a=fixture();await a.open();a.c.close();a.c.disconnect();
 const notice=a.states.at(-1);
 await a.c.reconnect();const ws=a.sockets.at(-1);ws.onopen();a.reply();
 assert.equal(ws.sent.at(-1).op,'read');
 assert.match(notice.message,/close was not sent/i);
 assert.equal(a.c.input('continue'),true);
 a.reply();assert.equal(ws.sent.at(-1).op,'input');
});

test('lost close confirmation requires a fresh explicit close after running proof',async()=>{
 for(const reason of ['disconnect','timeout','relay_ended','attachment_busy','rejected']){
  const a=fixture();await a.open();a.c.close();a.reply();
  const ws=a.sockets[0];assert.equal(ws.sent.at(-1).op,'close');
  if(reason==='disconnect')a.c.disconnect();
  else if(reason==='timeout')[...a.timers.values()][0].f();
  else if(reason==='rejected')a.reply({status:'rejected',error_code:'stale_epoch',next_sequence:0});
  else ws.onclose({reason,code:reason==='relay_ended'?4003:4409});
  assert.equal(a.c.status,'uncertain',reason);assert.equal(a.timers.size,0);
  assert.match(a.states.at(-1).message,/close was not confirmed/i);
  await a.c.reconnect();const next=a.sockets.at(-1);next.onopen();a.reply();
  assert.equal(next.sent.at(-1).op,'read');
  assert.equal(a.c.close(),true);a.reply();assert.equal(next.sent.at(-1).op,'close');
  a.reply({status:'closed',closed:true});assert.equal(a.c.status,'closed');
  assert.equal(a.creates,1);
 }
});

test('interrupted close preserves pending input replay only',async()=>{
 const a=fixture();await a.open();a.c.input('x');a.reply();
 const input=a.sockets[0].sent.at(-1);a.c.close();a.c.disconnect();
 assert.equal(a.c.status,'uncertain');
 await a.c.reconnect();const ws=a.sockets.at(-1);ws.onopen();a.reply({next_sequence:2});
 assert.deepEqual(ws.sent.at(-1),input);
 a.reply({next_sequence:2});assert.equal(ws.sent.at(-1).op,'read');
});

test('ended proof after lost close confirmation never sends another close',async()=>{
 const a=fixture();await a.open();a.c.close();a.reply();a.sockets[0].onclose();
 assert.equal(a.c.status,'uncertain');
 await a.c.reconnect();const ws=a.sockets.at(-1);ws.onopen();a.reply({status:'exited',exit_code:3});
 assert.equal(a.c.status,'closed');assert.equal(ws.sent.length,1);assert.equal(a.timers.size,0);
 assert.match(a.states.at(-1).message,/status 3/);
});

test('a closed output gap starts the final drain before queued input, resize or close',async()=>{
 for(const pending of ['input','resize','close']){
  const a=fixture();await a.open();const ws=a.sockets[0];
  if(pending==='input')a.c.input('unsent');
  if(pending==='resize')a.c.resize(40,100);
  if(pending==='close')a.c.close();
  a.reply({status:'gap',closed:true,error_code:'output_gap',first_offset:20,next_offset:20});
  assert.equal(a.c.status,'draining',pending);assert.equal(a.c.cursor,20);
  assert.equal(a.gaps.length,1);assert.equal(a.c.queuedBytes,0);
  assert.equal(a.c.input('late'),false);assert.equal(a.c.resize(40,100),false);assert.equal(a.c.close(),false);
  assert.equal(ws.sent.at(-1).cursor,20);
  const end={status:'exited',closed:true,exit_code:4,first_offset:20,next_offset:23};
  a.reply({...end,data:btoa('end')});assert.equal(a.c.cursor,20);
  a.writes[0].done();a.reply(end);
  assert.deepEqual(ws.sent.slice(1).map(f=>[f.op,f.cursor]),[['read',0],['read',20],['read',23]]);
  assert.equal(a.c.status,'closed');assert.match(a.states.at(-1).message,/status 4/);
  assert.equal(a.c.pendingMutation,null);assert.equal(a.timers.size,0);
 }
});

test('a malformed gap cannot advance the output cursor or dispatch pending work',async()=>{
 for(const fields of [{closed:'false'},{closed:true,exit_code:7}]){
  const a=fixture();await a.open();a.c.input('pending');
  a.reply({status:'gap',error_code:'output_gap',first_offset:20,next_offset:20,...fields});
  assert.equal(a.c.status,'error');assert.equal(a.c.cursor,0);assert.equal(a.gaps.length,0);
  assert.equal(a.sockets[0].sent.length,2);assert.equal(a.timers.size,0);
 }
});

test('a disconnect during a final drain cannot reopen input or silently confirm unseen output',async()=>{
 for(const running of [true,false]){
  const a=fixture();await a.open();a.reply({status:'exited',closed:true,exit_code:7,data:btoa('end'),next_offset:3});
  a.c.disconnect();await a.c.reconnect();const ws=a.sockets.at(-1);ws.onopen();
  a.reply(running?{next_offset:3}:{status:'exited',closed:true,exit_code:7,next_offset:3});
  a.writes[0].done();
  assert.equal(a.c.cursor,0);assert.equal(a.c.input('late'),false);assert.equal(ws.sent.length,1);
  assert.equal(a.c.status,running?'error':'closed');assert.equal(a.timers.size,0);
  if(!running)assert.match(a.states.at(-1).message,/3 bytes.*not confirmed/);
 }
});

test('canceling a busy retry does not free the refused ticket for a second automatic retry',async()=>{
 const a=fixture();await a.open();a.c.disconnect();
 const busy=async()=>{await a.c.reconnect();const ws=a.sockets.at(-1);ws.onopen();ws.onclose({code:4409,reason:'attachment_busy'});};
 await busy();assert.equal(busyTimers(a).length,1);a.c.disconnect();a.advance(59999);
 await busy();assert.equal(busyTimers(a).length,0);assert.equal(a.c.status,'disconnected');
 assert.match(a.states.at(-1).message,/ticket/i);assert.equal(a.tickets,3);assert.equal(a.creates,1);
});

test('early reconnect ticket quota preserves unconfirmed input and is distinct from authorization failure',async()=>{
 const a=fixture();await a.open();a.c.input('once');a.reply();a.c.disconnect();
 const pending=JSON.stringify(a.c.pendingMutation.frame),ticket=a.api.ticket;
 a.api.ticket=async()=>{throw Object.assign(Error('quota_exceeded'),{status:409});};
 assert.equal(await a.c.reconnect(),false);assert.equal(a.c.status,'uncertain');
 assert.match(a.states.at(-1).message,/ticket/i);assert.doesNotMatch(a.states.at(-1).message,/sign in/i);
 assert.equal(a.timers.size,0);assert.equal(a.sockets.length,1);
 a.api.ticket=ticket;await a.c.reconnect();const ws=a.sockets.at(-1);ws.onopen();a.reply({next_sequence:2});
 assert.equal(JSON.stringify(ws.sent.at(-1)),pending);assert.equal(a.creates,1);
});

test('a late renderer cannot acknowledge a full output frame replayed after reconnect',async()=>{
 const a=fixture();await a.open();
 const size=16*1024;
 const bytes=Uint8Array.from({length:size},(_,i)=>i&255);
 const old=a.sockets[0];
 assert.equal(old.sent.at(-1).max_bytes,size);
 a.reply({data:btoa('abc'),next_offset:3});a.writes[0].done();
 const frame={data:btoa(String.fromCharCode(...bytes)),next_offset:3+size};
 a.reply(frame);
 assert.equal(a.c.input('discard on disconnect'),true);
 assert.equal(a.c.cursor,3);
 assert.equal(old.sent.length,3);
 a.c.disconnect();
 assert.equal(a.c.queuedBytes,0);
 assert.equal(await a.c.reconnect(),true);
 const current=a.sockets.at(-1);current.onopen();
 a.reply({next_offset:frame.next_offset});
 assert.deepEqual(current.sent.at(-1),{op:'read',cursor:3,max_bytes:size});
 a.reply(frame);
 assert.deepEqual(a.writes[2].bytes,bytes);
 // Only the callback on the new attachment can release backpressure.
 a.writes[1].done();
 assert.equal(a.c.cursor,3);
 assert.equal(current.sent.length,2);
 a.writes[2].done();
 assert.deepEqual(current.sent.at(-1),{op:'read',cursor:frame.next_offset,max_bytes:size});
 assert.equal(current.sent.length,3);
 a.reply({status:'exited',closed:true,exit_code:17,next_offset:frame.next_offset});
 assert.equal(a.c.status,'closed');
 assert.match(a.states.at(-1).message,/status 17/);
 assert.equal(a.creates,1);
 assert.equal(a.tickets,2);
 assert.equal(a.timers.size,0);
});

test('one byte over the read limit never renders even at the same encoded length',async()=>{
 const a=fixture();await a.open();
 const size=16*1024;
 // Both lengths occupy the same number of base64 quartets.
 const data=btoa('x'.repeat(size+1));
 assert.equal(data.length,btoa('x'.repeat(size)).length);
 assert.equal(a.c.input('queued'),true);
 a.reply({data,next_offset:size+1});
 assert.equal(a.c.status,'error');
 assert.equal(a.c.cursor,0);
 assert.equal(a.writes.length,0);
 assert.equal(a.sockets[0].sent.length,2);
 assert.equal(a.sockets[0].closed,true);
 assert.equal(a.c.queuedBytes,0);
 assert.equal(a.timers.size,0);
});

test('resize coalescing preserves geometry on both sides of queued input',async()=>{
 const a=fixture();await a.open();
 const ws=a.sockets[0];
 a.c.resize(30,90);a.c.resize(31,91);a.c.input('stty size\r');a.c.resize(32,92);a.c.resize(33,93);
 a.reply();
 assert.deepEqual(ws.sent.at(-1),{op:'resize',rows:31,cols:91,sequence:1});
 a.reply({next_sequence:2});
 assert.deepEqual(ws.sent.at(-1),{op:'input',data:btoa('stty size\r'),sequence:2});
 a.reply({next_sequence:3});
 assert.deepEqual(ws.sent.at(-1),{op:'resize',rows:33,cols:93,sequence:3});
 a.reply({next_sequence:4});
 assert.equal(ws.sent.at(-1).op,'read');
});

test('a full queue can replace a trailing resize but never discard an earlier resize',async()=>{
 const a=fixture();await a.open();
 for(let i=0;i<64;i++){
  assert.equal(a.c.input('x'),true);
  assert.equal(a.c.resize(24,80+i),true);
 }
 assert.equal(a.c.queue.length,128);
 assert.equal(a.c.resize(30,150),true);
 assert.equal(a.c.queue.at(-1).cols,150);
 assert.equal(a.c.input('y'),false);
 a.reply();
 assert.equal(a.c.input('y'),true);
 const before=JSON.stringify(a.c.queue);
 assert.equal(a.c.resize(31,151),false);
 assert.equal(JSON.stringify(a.c.queue),before);
 assert.match(a.states.at(-1).message,/resize was not sent/);
});
