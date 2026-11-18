import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import {readFileSync} from 'node:fs';
const source=readFileSync(new URL('./terminal_controller.js',import.meta.url),'utf8');
const id='a'.repeat(32),epoch='b'.repeat(32);
function fixture(){
 const sockets=[],states=[],writes=[],gaps=[],timers=new Map();let tid=0,creates=0,tickets=0,encodes=0;
 const sandbox={TextEncoder:class {encode(text){encodes++;return new TextEncoder().encode(text);}},Uint8Array,atob,btoa,crypto:{randomUUID:()=> 'create-key'},setTimeout:(f,ms)=>{timers.set(++tid,{f,ms});return tid;},clearTimeout:n=>timers.delete(n)};
 vm.createContext(sandbox);vm.runInContext(source,sandbox);
 const api={create:async()=>{creates++;return {terminal:{id}};},ticket:async()=>{tickets++;return {ticket:'T'.repeat(43)};},socketURL:()=> 'wss://example.test/attach'};
 const c=new sandbox.AgentsTerminalController({api,socketFactory:(url,protocol)=>{const ws={url,protocol,sent:[],send(raw){this.sent.push(JSON.parse(raw));},close(){this.closed=true;}};sockets.push(ws);return ws;},render:{state:s=>states.push(s),gap:g=>gaps.push(g),write:(bytes,done)=>writes.push({bytes,done})},timers:sandbox});
 const reply=(changes={})=>sockets.at(-1).onmessage({data:JSON.stringify({version:1,session_id:id,agent_epoch:epoch,request_sha256:'c'.repeat(64),status:'running',next_sequence:1,first_offset:0,next_offset:0,...changes})});
 const open=async()=>{await c.connect({project:'1'.repeat(32),machine:'2'.repeat(32)});sockets.at(-1).onopen();reply();};
 return {c,api,sockets,states,writes,gaps,timers,reply,open,get encodes(){return encodes;},get creates(){return creates;},get tickets(){return tickets;}};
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
