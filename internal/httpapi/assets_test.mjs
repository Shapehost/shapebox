import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import vm from 'node:vm';
const assetsGo=readFileSync(new URL('./assets.go',import.meta.url),'utf8');
const source=assetsGo.split('const script = `')[1].split('`')[0];
const page=assetsGo.split('const page = `')[1].split('`')[0];
class Element {
 constructor(){this.value='';this.hidden=false;this.disabled=false;this.textContent='';this.children=[];this.listeners={};}
 append(...children){this.children.push(...children);}
 replaceChildren(...children){this.children=children;}
 setAttribute(){} focus(){} addEventListener(name,fn){this.listeners[name]=fn;}
}
function app(withEvents=false,pathname='/login'){
 const elements=new Map(),calls=[],responses=[],streams=[],timers=[];let now=0;class ClockDate extends Date{static now(){return now;}}
 class FakeEventSource{constructor(url){this.url=url;this.handlers={};this.readyState=1;this.closed=false;streams.push(this);}addEventListener(name,fn){this.handlers[name]=fn;}close(){this.closed=true;this.readyState=2;}}
 const get=id=>{if(!elements.has(id))elements.set(id,new Element());return elements.get(id);};
 const context=vm.createContext({AbortController,Date:ClockDate,btoa:value=>Buffer.from(value).toString('base64'),...(withEvents?{EventSource:FakeEventSource}:{}),document:{getElementById:get,createElement:()=>new Element()},location:{pathname,assign(){}},history:{replaceState(){}},window:{addEventListener(){},confirm:()=>true},setTimeout:(fn,ms)=>{timers.push({fn,ms,due:now+ms,active:true});return timers.length;},clearTimeout(id){if(timers[id-1])timers[id-1].active=false;},crypto:{randomUUID:()=> 'stable-key'},fetch:async(path,options)=>{if(path.endsWith('/snapshot-recovery'))return {status:200,ok:true,json:async()=>({snapshots:[],publications:[],restores:[]})};calls.push({path,options});return responses.shift()||{status:401,ok:false,json:async()=>({error:'unauthorized'})};}});
 vm.runInContext(source,context);
 return {get,calls,responses,streams,timers,setClock:value=>{now=value;},run:code=>vm.runInContext(code,context)};
}
const settle=()=>new Promise(resolve=>setImmediate(resolve));
const ok=value=>({status:200,ok:true,json:async()=>value});
test('ticket retry preserves identity and metadata replay never displays a secret',async()=>{
 const a=app();await settle();a.run('admin=true');a.get('ticket-pool').value='lab';a.get('ticket-ttl').value='900';
 a.responses.push({status:503,ok:false,json:async()=>({error:'temporarily_unavailable'})});
 await a.get('ticket-form').listeners.submit({preventDefault(){}});
 const first=JSON.parse(a.calls.at(-1).options.body);
 a.responses.push(ok({id:'ticket',pool:'lab',expires_at:'2030-01-01',token_available:false}));
 await a.get('ticket-form').listeners.submit({preventDefault(){}});
 assert.deepEqual(JSON.parse(a.calls.at(-1).options.body),first);
 assert.equal(a.get('ticket-secret').value,'');assert.equal(a.get('ticket-secret-label').hidden,true);
 assert.match(a.get('ticket-summary').textContent,/cannot be recovered/);
});
test('authorization loss clears sensitive DOM',async()=>{
 const a=app();await settle();a.run('admin=true');a.get('ticket-secret').value='secret';a.get('nodes').append(new Element());
 a.responses.push({status:403,ok:false,json:async()=>({error:'unauthorized'})});
 await a.run('refreshNodes()');
 assert.equal(a.get('ticket-secret').value,'');assert.equal(a.get('admin-nodes').hidden,true);assert.equal(a.get('nodes').children.length,0);
 assert.equal(a.get('message').textContent,'Administrator access is no longer available. Host data has been cleared.');
});
test('host data remains text and revoke cancellation makes no request',async()=>{
 const a=app();await settle();a.run('admin=true');const hostile='<img src=x onerror=alert(1)>';
 a.responses.push(ok({nodes:[{id:'node',pool:hostile,state:'Validating',sequence:0,capabilities:{value:hostile},last_heartbeat:null,certificate_expires_at:'2030-01-01'}]}));
 await a.run('refreshNodes()');
 const item=a.get('nodes').children[0];assert.equal(item.children[1].children[1].textContent,hostile);
 assert.match(item.children[2].children[1].textContent,/<img/);
 item.children[3].listeners.click();assert.equal(a.get('revoke-confirmation').hidden,false);
 const count=a.calls.length;a.get('cancel-revoke').listeners.click();assert.equal(a.calls.length,count);assert.equal(a.get('revoke-confirmation').hidden,true);
});

test('late ticket response cannot restore a secret after authorization loss',async()=>{
 const a=app();await settle();a.run('admin=true');a.get('ticket-pool').value='lab';a.get('ticket-ttl').value='900';
 let release;const pending=new Promise(resolve=>{release=resolve;});
 a.responses.push({status:200,ok:true,json:()=>pending});
 const submission=a.get('ticket-form').listeners.submit({preventDefault(){}});await settle();
 a.run('clearAdmin()');release({id:'ticket',pool:'lab',token_available:true,token:'secret',expires_at:'2030-01-01'});await submission;
 assert.equal(a.get('ticket-secret').value,'');assert.equal(a.get('ticket-result').hidden,true);
});

test('new ticket request invalidates an older in-flight retry response',async()=>{
 const a=app();await settle();a.run('admin=true');a.get('ticket-pool').value='lab';a.get('ticket-ttl').value='900';
 a.responses.push({status:503,ok:false,json:async()=>({error:'temporarily_unavailable'})});
 await a.get('ticket-form').listeners.submit({preventDefault(){}});
 let release;const pending=new Promise(resolve=>{release=resolve;});a.responses.push({status:200,ok:true,json:()=>pending});
 const retry=a.get('ticket-form').listeners.submit({preventDefault(){}});await settle();
 a.get('new-ticket').listeners.click();
 a.responses.push(ok({id:'new-ticket',pool:'lab',token_available:true,token:'new-secret',expires_at:'2030-01-01'}));
 await a.get('ticket-form').listeners.submit({preventDefault(){}});
 release({id:'old-ticket',pool:'lab',token_available:true,token:'old-secret',expires_at:'2030-01-01'});await retry;
 assert.equal(a.get('ticket-secret').value,'new-secret');assert.match(a.get('ticket-summary').textContent,/new-ticket/);assert.doesNotMatch(a.get('ticket-summary').textContent,/old-ticket/);
});

test('Ready host text limits the claim to Linux microVM checks',async()=>{
 const a=app();await settle();a.run('admin=true');
 a.responses.push(ok({nodes:[{id:'node',pool:'lab',state:'Ready',readiness_scope:'linux_microvm',sequence:3,capabilities:{},last_heartbeat:null,certificate_expires_at:'2030-01-01'}]}));
 await a.run('refreshNodes()');
 const text=element=>[element.textContent,...element.children.map(text)].join(' ');
 assert.match(text(a.get('nodes')),/Ready — Linux microVM checks passed/);
});

test('host inventory follows the page cursor and stops on a non-advancing cursor',async()=>{
 const a=app();await settle();a.run('admin=true');
 const node=id=>({id,pool:'lab',state:'Validating',sequence:0,capabilities:{},last_heartbeat:null,certificate_expires_at:'2030-01-01'});
 a.responses.push(ok({nodes:[node('a1'),node('a2')],next_after:'a2'}),ok({nodes:[node('b1')]}));
 await a.run('refreshNodes()');
 assert.deepEqual(a.calls.map(c=>c.path).filter(p=>p.startsWith('/v1/nodes')),['/v1/nodes?limit=500','/v1/nodes?limit=500&after=a2']);
 assert.equal(a.get('nodes').children.length,3);
 const b=app();await settle();b.run('admin=true');
 b.responses.push(ok({nodes:[node('a1')],next_after:'a1'}),ok({nodes:[node('a1')],next_after:'a1'}));
 await b.run('refreshNodes()');
 assert.equal(b.calls.filter(c=>c.path.startsWith('/v1/nodes')).length,2);
});

const template={id:'t1',spec:{name:'Linux',vcpus:1,memory_mib:128,network_mode:'restricted_ipv4_egress',overhead_mib:64,disk_mib:256}};
const machine={id:'m1',template_id:'t1',generation:2,desired_state:'running',observed_state:'stopped',runtime_current:false};
async function machineApp(manage=true){const a=app();await settle();a.responses.push(ok({templates:[template],can_manage:manage}),ok({machines:[machine]}));await a.run("selectProject('p1')");return a;}
const allText=element=>[element.textContent,...element.children.map(allText)].join(' ');
test('machine lost POST reply locks selectors and retries exact body and key',async()=>{
 const a=await machineApp();a.responses.push({status:503,ok:false,json:async()=>({error:'temporarily_unavailable'})});await a.run("beginMachine('create')");
 const original=a.calls.at(-1);assert.equal(a.get('project-select').disabled,true);assert.equal(a.get('machine-template').disabled,true);
 a.get('machine-template').value='other-template';a.get('project-select').value='p2';a.get('project-select').listeners.change();assert.equal(a.run('projectID'),'p1');
 a.responses.push(ok({machine:{operation_id:'op1'}}),ok({templates:[template],can_manage:true}),ok({machines:[machine]}),ok({Status:'pending',ObservedState:{}}));await a.run('sendMachine()');
 const posts=a.calls.filter(c=>c.options.method==='POST');assert.equal(posts.length,2);assert.equal(posts[1].path,original.path);assert.equal(posts[1].options.body,original.options.body);assert.equal(a.get('project-select').disabled,false);assert.match(a.get('machine-operation').textContent,/pending/);assert.match(allText(a.get('machine-list')),/Not current/);
});
test('viewer and refreshed access disable mutations and denial clears project data',async()=>{
 const a=await machineApp(false);const n=a.calls.length;await a.run("beginMachine('create')");assert.equal(a.calls.length,n);assert.equal(a.get('create-machine').disabled,true);
 a.responses.push(ok({templates:[template],can_manage:true}),ok({machines:[machine]}));await a.run('refreshMachines()');assert.equal(a.get('create-machine').disabled,false);
 a.responses.push({status:403,ok:false,json:async()=>({error:'unauthorized'})});await a.run("beginMachine('create')");assert.equal(a.get('machine-area').hidden,true);assert.equal(a.get('machine-list').children.length,0);assert.equal(a.run('canManage'),false);
});
test('late project response cannot replace new project',async()=>{
 const a=await machineApp();let release;a.responses.push({status:200,ok:true,json:()=>new Promise(r=>release=r)});const old=a.run('refreshMachines()');await settle();
 a.responses.push(ok({templates:[],can_manage:false}),ok({machines:[]}));await a.run("selectProject('p2')");release({templates:[template],can_manage:true});await old;assert.equal(a.run('projectID'),'p2');assert.equal(a.run('canManage'),false);assert.equal(a.get('machine-template').children.length,0);
});
test('logout fences late machine POST and clears rendered state',async()=>{
 const a=await machineApp();let release;a.responses.push({status:200,ok:true,json:()=>new Promise(r=>release=r)});const pending=a.run("beginMachine('create')");await settle();a.responses.push(ok({}));await a.get('logout').listeners.click();release({stop:{operation_id:'late'}});await pending;assert.equal(a.get('machine-area').hidden,true);assert.equal(a.get('machine-operation').textContent,'');assert.equal(a.run('machineRequest'),null);
});
test('hostile machine fields remain text and failed operation is visible',async()=>{
 const a=await machineApp();const hostile='<img src=x onerror=alert(1)>';a.run("operationID='op1'");a.responses.push(ok({templates:[{...template,spec:{...template.spec,name:hostile}}],can_manage:true}),ok({machines:[{...machine,id:hostile}]}),ok({Status:'failed',ObservedState:{error:hostile}}));await a.run('refreshMachines()');assert.equal(a.get('machine-list').children[0].children[0].textContent,hostile);assert.match(a.get('machine-operation').textContent,/failed/);assert.match(a.get('machine-operation').textContent,/<img/);assert.equal(a.run('operationDone'),true);
});
test('definitive rejection is shown without issuing a new mutation',async()=>{
 const a=await machineApp();a.responses.push({status:409,ok:false,json:async()=>({error:'no_capacity'})});await a.run("beginMachine('create')");assert.match(a.get('machine-message').textContent,/no_capacity/);assert.equal(a.run('machineRequest'),null);assert.equal(a.get('project-select').disabled,false);
});
test('older concurrent refresh cannot restore management permission',async()=>{
 const a=await machineApp();let release;a.responses.push({status:200,ok:true,json:()=>new Promise(r=>release=r)});const old=a.run('refreshMachines()');await settle();a.responses.push(ok({templates:[template],can_manage:false}),ok({machines:[machine]}));await a.run('refreshMachines()');release({templates:[template],can_manage:true});await old;assert.equal(a.get('create-machine').disabled,true);
});
test('polling stops at its budget and refresh explicitly renews it',async()=>{
 const a=await machineApp();a.run('pollCount=60');a.responses.push(ok({templates:[template],can_manage:true}),ok({machines:[machine]}));await a.run('refreshMachines()');assert.match(a.get('machine-message').textContent,/paused after 3 minutes/);a.responses.push(ok({templates:[template],can_manage:true}),ok({machines:[machine]}));a.get('refresh-machines').listeners.click();await settle();assert.equal(a.run('pollCount'),0);
});
test('template summary shows usable resources without opaque policy identifiers',async()=>{
 const a=await machineApp();assert.match(a.get('template-info').textContent,/1 vCPU · 128 MiB guest RAM/);assert.match(a.get('template-info').textContent,/64 MiB reserved runtime overhead/);assert.match(a.get('template-info').textContent,/private networks and peer machines blocked/);assert.doesNotMatch(a.get('template-info').textContent,/artifact_policy_id|network_mode|\{/);
});
test('pending and stale runtime actions are fenced; clean stop enables start',async()=>{
 const a=await machineApp();assert.match(allText(a.get('machine-list')),/pending or uncertain/);const n=a.calls.length;await a.run("beginMachine('stop','m1')");await a.run("beginMachine('delete','m1')");assert.equal(a.calls.length,n);
 assert.equal(a.run("machineActionAllowed({desired_state:'running',observed_state:'running',runtime_current:false},'stop')"),false);
 assert.equal(a.run("machineActionAllowed({desired_state:'running',observed_state:'running',runtime_current:true},'stop')"),true);
 assert.equal(a.run("machineActionAllowed({desired_state:'stopped',observed_state:'stopped',runtime_stopped_at:'2026-11-11'},'start')"),true);
 assert.equal(a.run("machineActionAllowed({desired_state:'stopped',observed_state:'stopped'},'delete')"),false);
});
test('project denial clears project data without claiming lost administrator access',async()=>{
 const a=await machineApp();a.run('admin=true');a.get('admin-nodes').hidden=false;a.responses.push({status:403,ok:false,json:async()=>({error:'unauthorized'})});await a.run('refreshMachines()');assert.equal(a.run('admin'),true);assert.equal(a.get('admin-nodes').hidden,false);assert.match(a.get('message').textContent,/Project access was denied/);assert.doesNotMatch(a.get('message').textContent,/Administrator/);assert.equal(a.get('machine-list').children.length,0);
});
test('list after reload exposes the lifecycle operation rather than historic create',async()=>{
 const a=await machineApp();const listed={...machine,lifecycle_operation_id:'stop-op',current_operation_id:'create-op'};a.responses.push(ok({templates:[template],can_manage:false}),ok({machines:[listed]}));await a.run('refreshMachines()');const view=a.get('machine-list').children[0].children.find(c=>c.textContent==='View operation');assert.ok(view);assert.equal(view.disabled,false);
 a.responses.push(ok({templates:[template],can_manage:false}),ok({machines:[listed]}),ok({Status:'failed',ObservedState:{error:'stop failed'}}));await view.listeners.click();assert.match(a.get('machine-operation').textContent,/Lifecycle operation stop-op: failed/);assert.equal(a.calls.at(-1).path,'/v1/projects/p1/operations/stop-op');assert.doesNotMatch(a.get('machine-operation').textContent,/create-op/);
});
test('new incarnation replaces selected operation and fences its late response',async()=>{
 const a=await machineApp();const old={...machine,generation:1,lifecycle_operation_id:'old-op'};a.responses.push(ok({templates:[template],can_manage:true}),ok({machines:[old]}));await a.run('refreshMachines()');let release;a.responses.push(ok({templates:[template],can_manage:true}),ok({machines:[old]}),{status:200,ok:true,json:()=>new Promise(r=>release=r)});const pending=a.run("viewMachineOperation('m1','old-op')");await settle();const current={...machine,generation:2,lifecycle_operation_id:'new-op'};a.responses.push(ok({templates:[template],can_manage:true}),ok({machines:[current]}),ok({Status:'pending',ObservedState:{}}));await a.run('refreshMachines()');release({Status:'succeeded',ObservedState:{}});await pending;assert.match(a.get('machine-operation').textContent,/new-op: pending/);assert.doesNotMatch(a.get('machine-operation').textContent,/succeeded/);assert.equal(a.run('selectedMachineID'),'m1');assert.equal(a.run('selectedGeneration'),2);
});

test('confirmed stopped runtime can reconcile desired running through Stop before cold Start',async()=>{
 const a=await machineApp();const stopped={...machine,desired_state:'running',observed_state:'stopped',runtime_current:false,runtime_stopped_at:'2026-11-11T10:00:00Z'};
 a.responses.push(ok({templates:[template],can_manage:true}),ok({machines:[stopped]}));await a.run('refreshMachines()');
 const buttons=a.get('machine-list').children[0].children;assert.equal(buttons.find(c=>c.textContent==='Stop machine').disabled,false);assert.equal(buttons.find(c=>c.textContent==='Start machine').disabled,true);
 a.responses.push(ok({stop:{machine_id:'m1',operation_id:'recovery-stop'}}),ok({templates:[template],can_manage:true}),ok({machines:[{...stopped,desired_state:'stopped',lifecycle_operation_id:'recovery-stop'}]}),ok({Status:'succeeded',ObservedState:{}}));await a.run("beginMachine('stop','m1')");
 const request=a.calls.find(c=>c.options.method==='POST');assert.equal(request.path,'/v1/projects/p1/machines/m1/stop');assert.equal(a.get('machine-list').children[0].children.find(c=>c.textContent==='Start machine').disabled,false);
});

async function watchedApp(){const a=app(true);await settle();const m={...machine,desired_state:'running',observed_state:'running',runtime_current:true,lifecycle_operation_id:'op1'};a.responses.push(ok({templates:[template],can_manage:true}),ok({machines:[m]}));await a.run("selectProject('p1')");queueWatch(a,m);await a.run("viewMachineOperation('m1','op1')");return {a,m};}
function queueWatch(a,m,status='running'){a.responses.push(ok({templates:[template],can_manage:true}),ok({machines:[m]}),ok({Status:status,ObservedState:{}}));}
function notify(stream,revision=0,operation='op1'){stream.handlers.operation({data:JSON.stringify({operation_id:operation,type:revision?'operation.transitioned':'operation.requested',revision,created_at:'2026-11-11T12:00:00Z'}),lastEventId:'v1:'+Buffer.from('p1').toString('base64url')+':'+Buffer.from(operation).toString('base64url')+':'+revision});}
test('SSE refreshes snapshots without replacing stream or looping on duplicate replay',async()=>{const {a,m}=await watchedApp();const stream=a.streams[0];assert.equal(a.streams.length,1);queueWatch(a,m);notify(stream);await settle();assert.equal(a.streams.length,1);const calls=a.calls.length;notify(stream);await settle();assert.equal(a.calls.length,calls);assert.match(a.get('machine-operation').textContent,/running/);queueWatch(a,m,'succeeded');notify(stream,1);await settle();assert.equal(stream.closed,true);assert.match(a.get('machine-operation').textContent,/succeeded/);});
test('SSE callbacks are fenced after view change and logout',async()=>{const {a,m}=await watchedApp();const old=a.streams[0];a.responses.push(ok({templates:[],can_manage:false}),ok({machines:[]}));await a.run("selectProject('p2')");const count=a.calls.length;notify(old);old.onerror();await settle();assert.equal(a.calls.length,count);assert.equal(old.closed,true);assert.equal(a.get('machine-operation').textContent,'');a.run('clearMachines()');});
test('SSE opaque failures resync and stop after bounded retry budget',async()=>{const {a,m}=await watchedApp();const stream=a.streams[0];for(let i=0;i<3;i++){queueWatch(a,m);stream.onerror();await settle();}assert.equal(stream.closed,true);assert.equal(a.streams.length,1);assert.match(a.get('machine-message').textContent,/Refreshing server status automatically/);queueWatch(a,m);await a.run('refreshMachines()');assert.equal(a.streams.length,1);});
test('SSE invalid cursor resyncs instead of inferring event status',async()=>{const {a,m}=await watchedApp();const stream=a.streams[0];queueWatch(a,m);notify(stream,2);await settle();assert.equal(stream.closed,true);assert.match(a.get('machine-message').textContent,/history could not be verified/);assert.match(a.get('machine-operation').textContent,/running/);assert.equal(a.streams.length,1);});
test('SSE watch lifetime stops without restarting on ordinary refresh',async()=>{const {a,m}=await watchedApp();const stream=a.streams[0];a.timers.find(t=>t.ms===180000).fn();assert.equal(stream.closed,true);queueWatch(a,m);await a.run('refreshMachines()');assert.equal(a.streams.length,1);assert.match(a.get('machine-message').textContent,/paused after 3 minutes/);});
test('SSE authorization failure closes stream and cannot restore project data',async()=>{const {a}=await watchedApp();const stream=a.streams[0];a.responses.push({status:403,ok:false,json:async()=>({error:'unauthorized'})});notify(stream);await settle();assert.equal(stream.closed,true);assert.equal(a.get('machine-area').hidden,true);const n=a.calls.length;notify(stream,1);stream.onerror();await settle();assert.equal(a.calls.length,n);assert.equal(a.get('machine-list').children.length,0);});
test('SSE closes on logout and discards old callbacks',async()=>{const {a}=await watchedApp();const stream=a.streams[0];a.responses.push(ok({}));await a.get('logout').listeners.click();assert.equal(stream.closed,true);const n=a.calls.length;notify(stream);await settle();assert.equal(a.calls.length,n);assert.equal(a.get('machine-operation').textContent,'');});
test('SSE lifecycle replacement closes old stream and opens exactly one successor',async()=>{const {a,m}=await watchedApp();const old=a.streams[0];const next={...m,generation:3,lifecycle_operation_id:'op2'};queueWatch(a,next);await a.run('refreshMachines()');assert.equal(old.closed,true);assert.equal(a.streams.length,2);assert.equal(a.streams[1].closed,false);assert.match(a.streams[1].url,/op2\/events$/);const n=a.calls.length;notify(old);await settle();assert.equal(a.calls.length,n);});

test('SSE failure at 120 seconds keeps overall 180 second fallback deadline',async()=>{const {a,m}=await watchedApp();const budget=a.timers.find(t=>t.ms===180000);a.setClock(120000);const stream=a.streams[0];stream.readyState=2;queueWatch(a,m);stream.onerror();await settle();assert.equal(budget.active,true);assert.equal(a.run('eventBudget.deadline'),180000);a.setClock(180000);budget.fn();assert.equal(a.run('eventBudget.expired'),true);assert.equal(a.run('machineTimer'),null);const n=a.calls.length;for(const timer of a.timers.filter(t=>t.ms===3000))timer.fn();await settle();assert.equal(a.calls.length,n);assert.equal(a.streams.length,1);});
test('continuous snapshot refreshes do not extend the shared watch budget',async()=>{const {a,m}=await watchedApp();const budget=a.timers.find(t=>t.ms===180000);for(const elapsed of [30000,90000,179000]){a.setClock(elapsed);queueWatch(a,m);await a.run('refreshMachines()');assert.equal(a.run('eventBudget.deadline'),180000);}assert.equal(a.timers.filter(t=>t.ms===180000).length,1);a.setClock(180000);budget.fn();queueWatch(a,m);await a.run('refreshMachines()');assert.equal(a.run('machineTimer'),null);assert.equal(a.streams.length,1);});
test('SSE event types must match their revision domain',async()=>{for(const [revision,type] of [[0,'operation.transitioned'],[1,'operation.requested']]){const {a,m}=await watchedApp();const stream=a.streams[0];queueWatch(a,m);stream.handlers.operation({data:JSON.stringify({operation_id:'op1',type,revision,created_at:'2026-11-11T12:00:00Z'}),lastEventId:'v1:cDE:b3Ax:'+revision});await settle();assert.equal(stream.closed,true);assert.match(a.get('machine-message').textContent,/history could not be verified/);}});

test('terminal action requires manageable current running incarnation',async()=>{
 const a=app();await settle();a.run("projectID='p';terminalEnabled=true;canManage=true;machines=[{id:'m',generation:1,node_id:'n',desired_state:'running',observed_state:'running',runtime_current:true}];renderMachines()");
 assert.ok(a.get('machine-list').children[0].children.some(x=>x.textContent==='Terminal'));
 for(const mutation of ["canManage=false","canManage=true;machines[0].runtime_current=false","machines[0].runtime_current=true;machines[0].observed_state='stopped'"]){a.run(mutation+';renderMachines()');assert.equal(a.get('machine-list').children[0].children.some(x=>x.textContent==='Terminal'),false);}
});
test('terminal is disposed on generation change, permission loss and project teardown',async()=>{
 const a=app();await settle();a.run("window.AgentsTerminalUI=class{constructor(){this.disposed=false}dispose(){this.disposed=true}};projectID='p';terminalEnabled=true;canManage=true;machines=[{id:'m',generation:1,node_id:'n',desired_state:'running',observed_state:'running',runtime_current:true}];openTerminalPanel(machines[0]);globalThis.oldPanel=terminalPanel;machines[0].generation=2;renderMachines()");
 assert.equal(a.run('oldPanel.disposed'),true);assert.equal(a.get('terminal-panel').hidden,true);
 a.run('openTerminalPanel(machines[0]);globalThis.oldPanel=terminalPanel;canManage=false;renderMachines()');assert.equal(a.run('oldPanel.disposed'),true);
 a.run('canManage=true;openTerminalPanel(machines[0]);globalThis.oldPanel=terminalPanel;clearMachines()');assert.equal(a.run('oldPanel.disposed'),true);assert.equal(a.get('terminal-screen').children.length,0);
});

test('terminal reveal scrolls and focuses a control without activating a shell',async()=>{const a=app();await settle();let scrolled=0,focused='';a.get('terminal-panel').scrollIntoView=options=>{assert.equal(options.block,'start');scrolled++};a.get('terminal-new').focus=()=>{focused='new'};a.get('terminal-reconnect').focus=()=>{focused='reconnect'};a.get('terminal-reconnect').disabled=true;const before=a.calls.length;a.run('revealTerminalPanel()');assert.equal(focused,'new');a.get('terminal-reconnect').disabled=false;a.run('revealTerminalPanel()');assert.equal(focused,'reconnect');assert.equal(scrolled,2);assert.equal(a.calls.length,before)});

test('terminal action stays hidden without explicit server capability',async()=>{const a=app();await settle();a.run("projectID='p';canManage=true;machines=[{id:'m',generation:1,node_id:'n',desired_state:'running',observed_state:'running',runtime_current:true}];renderMachines()");assert.equal(a.get('machine-list').children[0].children.some(x=>x.textContent==='Terminal'),false);a.run('terminalEnabled=true;renderMachines()');assert.equal(a.get('machine-list').children[0].children.some(x=>x.textContent==='Terminal'),true);a.run('terminalEnabled=false;renderMachines()');assert.equal(a.get('machine-list').children[0].children.some(x=>x.textContent==='Terminal'),false)});

test('dead resumed runtime exposes only explicit checkpoint cleanup with stable retry',async()=>{
 const a=await machineApp();a.run("machines=[{id:'m1',desired_state:'running',observed_state:'recovery_required'}];renderMachines()");
 const text=allText(a.get('machine-list'));assert.match(text,/reservations remain held/);assert.doesNotMatch(text,/Idle and wake|pending or uncertain/);
 for(const action of ['start','stop','delete'])assert.equal(a.run(`machineActionAllowed(machines[0],'${action}')`),false);
 const count=a.calls.length;await a.run("beginMachine('delete','m1')");assert.equal(a.calls.length,count);
 a.responses.push({status:503,ok:false,json:async()=>({error:'temporarily_unavailable'})});await a.run("beginMachine('checkpoint-delete','m1')");
 const first=a.calls.at(-1);assert.equal(first.path,'/v1/projects/p1/machines/m1/checkpoint-delete');
 a.responses.push({status:503,ok:false,json:async()=>({error:'temporarily_unavailable'})});await a.run('sendMachine()');assert.equal(a.calls.at(-1).options.body,first.options.body);
 const viewer=await machineApp(false);viewer.run("machines=[{id:'m1',desired_state:'running',observed_state:'recovery_required'}];renderMachines()");const before=viewer.calls.length;await viewer.run("beginMachine('checkpoint-delete','m1')");assert.equal(viewer.calls.length,before);assert.doesNotMatch(allText(viewer.get('machine-list')),/Delete checkpoint machine/);
});

test('failed suspend abort is offered to writers only, confirmed, and retried with the same key',async()=>{
 const a=await machineApp();a.run("machines=[{id:'m1',desired_state:'suspended',observed_state:'running',suspend_abortable:true}];renderMachines()");assert.match(allText(a.get('machine-list')),/clock jumps forward/);
 assert.equal(a.run("machineActionAllowed(machines[0],'checkpoint-suspend-abort')"),true);for(const action of ['start','stop','delete','checkpoint-delete','checkpoint-abort'])assert.equal(a.run(`machineActionAllowed(machines[0],'${action}')`),false);
 a.run('window.confirm=()=>false');const before=a.calls.length;await a.run("beginMachine('checkpoint-suspend-abort','m1')");assert.equal(a.calls.length,before);
 a.run('window.confirm=()=>true');a.responses.push({status:503,ok:false,json:async()=>({error:'temporarily_unavailable'})});await a.run("beginMachine('checkpoint-suspend-abort','m1')");const first=a.calls.at(-1);assert.equal(first.path,'/v1/projects/p1/machines/m1/checkpoint-suspend-abort');
 a.responses.push({status:503,ok:false,json:async()=>({error:'temporarily_unavailable'})});await a.run('sendMachine()');assert.equal(a.calls.at(-1).options.body,first.options.body);
 a.run("machineRequest=null;machines[0].suspend_abortable=false;renderMachines()");assert.equal(a.run("machineActionAllowed(machines[0],'checkpoint-suspend-abort')"),false);assert.doesNotMatch(allText(a.get('machine-list')),/Cancel failed suspend/);
 const viewer=await machineApp(false);viewer.run("machines=[{id:'m1',desired_state:'suspended',observed_state:'running',suspend_abortable:true}];renderMachines()");const count=viewer.calls.length;await viewer.run("beginMachine('checkpoint-suspend-abort','m1')");assert.equal(viewer.calls.length,count);assert.doesNotMatch(allText(viewer.get('machine-list')),/Cancel failed suspend/);
});

test('prelaunch refusal distinguishes pending cancellation and retained checkpoint',async()=>{
 const a=await machineApp();a.run("machines=[{id:'m1',desired_state:'running',observed_state:'resume_refused'}];renderMachines()");assert.match(allText(a.get('machine-list')),/durably cancels/);assert.doesNotMatch(allText(a.get('machine-list')),/Idle and wake/);
 for(const action of ['start','stop','delete','checkpoint-delete'])assert.equal(a.run(`machineActionAllowed(machines[0],'${action}')`),false);
 a.responses.push({status:503,ok:false,json:async()=>({error:'temporarily_unavailable'})});await a.run("beginMachine('checkpoint-abort','m1')");const first=a.calls.at(-1);assert.equal(first.path,'/v1/projects/p1/machines/m1/checkpoint-abort');a.responses.push({status:503,ok:false,json:async()=>({error:'temporarily_unavailable'})});await a.run('sendMachine()');assert.equal(a.calls.at(-1).options.body,first.options.body);
 a.run("machineRequest=null;machines[0].desired_state='suspended';renderMachines()");assert.match(allText(a.get('machine-list')),/loses all saved RAM and running processes/);assert.equal(a.run("machineActionAllowed(machines[0],'checkpoint-abort')"),false);assert.equal(a.run("machineActionAllowed(machines[0],'checkpoint-delete')"),true);
});

test('CKP-10 S2 damaged checkpoint: class-level reason, fence, operator-class delete, no reset',async()=>{
 const diagnosed={state:'diagnosed',reason:'artifact_damaged',disk_data_preserved:true,fence_available:true,operator_disposal:false,quota_attribution:'project'};
 const a=await machineApp();a.run(`machines=[{id:'m1',desired_state:'running',observed_state:'resuming',checkpoint_damage:${JSON.stringify(diagnosed)}}];renderMachines()`);
 const text=allText(a.get('machine-list'));assert.match(text,/A saved checkpoint file is damaged/);assert.match(text,/intact copy of the saved disks remains/);assert.doesNotMatch(text,/Waiting for a current running observation/);assert.doesNotMatch(text,/Idle and wake/);assert.doesNotMatch(text,/[Rr]eset/);
 for(const action of ['start','stop','delete','checkpoint-delete','checkpoint-abort','checkpoint-cold-recover'])assert.equal(a.run(`machineActionAllowed(machines[0],'${action}')`),false);
 assert.equal(a.run("machineActionAllowed(machines[0],'checkpoint-damage-fence')"),true);
 a.run('window.confirm=()=>false');const before=a.calls.length;await a.run("beginMachine('checkpoint-damage-fence','m1')");assert.equal(a.calls.length,before);
 a.run('window.confirm=()=>true');a.responses.push({status:503,ok:false,json:async()=>({error:'temporarily_unavailable'})});await a.run("beginMachine('checkpoint-damage-fence','m1')");const first=a.calls.at(-1);assert.equal(first.path,'/v1/projects/p1/machines/m1/checkpoint-damage-fence');
 a.responses.push({status:503,ok:false,json:async()=>({error:'temporarily_unavailable'})});await a.run('sendMachine()');assert.equal(a.calls.at(-1).options.body,first.options.body);
 // A D5 that is not yet persistent: held, no fence.
 a.run(`machineRequest=null;machines=[{id:'m1',desired_state:'running',observed_state:'resuming',checkpoint_damage:${JSON.stringify({...diagnosed,reason:'artifact_unreadable',fence_available:false})}}];renderMachines()`);assert.match(allText(a.get('machine-list')),/checked again/);assert.equal(a.run("machineActionAllowed(machines[0],'checkpoint-damage-fence')"),false);assert.doesNotMatch(allText(a.get('machine-list')),/Stop held resume/);
 // Fenced, typed class: nothing to do yet in S2.
 a.run(`machines=[{id:'m1',desired_state:'suspended',observed_state:'checkpoint_damaged',checkpoint_damage:${JSON.stringify({...diagnosed,state:'fenced',fence_available:false})}}];renderMachines()`);assert.match(allText(a.get('machine-list')),/not available yet/);for(const action of ['start','stop','delete','checkpoint-delete','checkpoint-damage-fence','checkpoint-cold-recover'])assert.equal(a.run(`machineActionAllowed(machines[0],'${action}')`),false);
 // Lost, operator class: delete hands the files to an operator.
 a.run(`machines=[{id:'m1',desired_state:'suspended',observed_state:'checkpoint_lost',checkpoint_damage:${JSON.stringify({state:'fenced',reason:'integrity_suspect',disk_data_preserved:false,operator_disposal:true,delete_available:true,quota_attribution:'project'})}}];renderMachines()`);
 const lost=allText(a.get('machine-list'));assert.match(lost,/failed an integrity check/);assert.match(lost,/No intact copy/);assert.equal(a.run("machineActionAllowed(machines[0],'checkpoint-delete')"),true);assert.equal(a.run("machineActionAllowed(machines[0],'delete')"),false);
 a.responses.push({status:503,ok:false,json:async()=>({error:'temporarily_unavailable'})});await a.run("beginMachine('checkpoint-delete','m1')");assert.equal(a.calls.at(-1).path,'/v1/projects/p1/machines/m1/checkpoint-delete');
 // Awaiting the operator: no action, platform-charged.
 a.run(`machineRequest=null;machines=[{id:'m1',desired_state:'suspended',observed_state:'awaiting_operator_disposal',checkpoint_damage:${JSON.stringify({state:'awaiting_operator_disposal',reason:'legacy_checkpoint',disk_data_preserved:true,operator_disposal:true,quota_attribution:'platform'})}}];renderMachines()`);
 assert.match(allText(a.get('machine-list')),/no longer charged to this project/);for(const action of ['start','stop','delete','checkpoint-delete','checkpoint-damage-fence'])assert.equal(a.run(`machineActionAllowed(machines[0],'${action}')`),false);
 // Viewers see the reason, never an action.
 const viewer=await machineApp(false);viewer.run(`machines=[{id:'m1',desired_state:'running',observed_state:'resuming',checkpoint_damage:${JSON.stringify(diagnosed)}}];renderMachines()`);assert.match(allText(viewer.get('machine-list')),/damaged/);assert.doesNotMatch(allText(viewer.get('machine-list')),/Stop held resume/);const count=viewer.calls.length;await viewer.run("beginMachine('checkpoint-damage-fence','m1')");assert.equal(viewer.calls.length,count);
 // An unknown future state stays inert (REV_S3 parity, §4.2).
 a.run("machines=[{id:'m1',desired_state:'suspended',observed_state:'checkpoint_reset_pending'}];renderMachines()");for(const action of ['start','stop','delete','checkpoint-delete','checkpoint-damage-fence'])assert.equal(a.run(`machineActionAllowed(machines[0],'${action}')`),false);
});

test('cold recovery requires confirmation, preserves exact acknowledgment on retry, and guides two-owner deletion',async()=>{
 const a=await machineApp();a.run("machines=[{id:'m1',desired_state:'suspended',observed_state:'resume_refused'}];renderMachines();window.confirm=()=>false");const before=a.calls.length;await a.run("beginMachine('checkpoint-cold-recover','m1')");assert.equal(a.calls.length,before);
 a.run('window.confirm=()=>true');a.responses.push({status:503,ok:false,json:async()=>({error:'temporarily_unavailable'})});await a.run("beginMachine('checkpoint-cold-recover','m1')");const first=a.calls.at(-1);assert.equal(first.path,'/v1/projects/p1/machines/m1/checkpoint-cold-recover');assert.equal(JSON.parse(first.options.body).acknowledge_process_loss,true);
 a.responses.push({status:503,ok:false,json:async()=>({error:'temporarily_unavailable'})});await a.run('sendMachine()');assert.equal(a.calls.at(-1).options.body,first.options.body);
 a.run("machineRequest=null;machines=[{id:'m1',cold_recovered:true,cold_source_held:true,desired_state:'stopped',observed_state:'stopped',runtime_stopped_at:'2026-01-01T00:00:00Z'}];renderMachines()");assert.equal(a.run("machineActionAllowed(machines[0],'start')"),false);assert.equal(a.run("machineActionAllowed(machines[0],'delete')"),false);assert.equal(a.run("machineActionAllowed(machines[0],'checkpoint-delete')"),true);assert.match(allText(a.get('machine-list')),/Collect old checkpoint/);
 a.run('machines[0].cold_source_held=false');assert.equal(a.run("machineActionAllowed(machines[0],'checkpoint-delete')"),false);assert.equal(a.run("machineActionAllowed(machines[0],'delete')"),true);
 const viewer=await machineApp(false);viewer.run("machines=[{id:'m1',desired_state:'suspended',observed_state:'resume_refused'}];renderMachines()");assert.doesNotMatch(allText(viewer.get('machine-list')),/Cold recover —/);
});

test('cold source collection confirmation preserves the current owner explicitly',async()=>{
 const a=await machineApp();a.run("machines=[{id:'m1',cold_recovered:true,cold_source_held:true,desired_state:'stopped',observed_state:'stopped',runtime_stopped_at:'2026-01-01T00:00:00Z'}];globalThis.confirmation='';window.confirm=message=>{confirmation=message;return false;}");const before=a.calls.length;await a.run("beginMachine('checkpoint-delete','m1')");assert.equal(a.calls.length,before);assert.match(a.run('confirmation'),/Collect the old checkpoint and its source disks/);assert.match(a.run('confirmation'),/current stopped machine and its disks will be preserved/);assert.doesNotMatch(a.run('confirmation'),/Delete this machine/);
 a.run('machines[0].cold_source_held=false');await a.run("beginMachine('delete','m1')");assert.match(a.run('confirmation'),/Delete this machine and its retained disks/);assert.doesNotMatch(a.run('confirmation'),/will be preserved/);assert.equal(a.calls.length,before);
});

test('cold disposal is explicit and retains source-only deletion after proof',async()=>{
 const a=await machineApp();a.run("machines=[{id:'m1',cold_recovered:true,cold_source_held:true,cold_pending:true,desired_state:'running',observed_state:'pending'}];renderMachines();window.confirm=()=>false");assert.match(allText(a.get('machine-list')),/Dispose cold preparation/);assert.doesNotMatch(allText(a.get('machine-list')),/Cold recovery uses a fresh boot/);const before=a.calls.length;await a.run("beginMachine('checkpoint-cold-dispose','m1')");assert.equal(a.calls.length,before);
 for(const action of ['start','stop','delete','checkpoint-delete'])assert.equal(a.run(`machineActionAllowed(machines[0],'${action}')`),false);
 a.run('window.confirm=()=>true');a.responses.push({status:503,ok:false,json:async()=>({error:'temporarily_unavailable'})});await a.run("beginMachine('checkpoint-cold-dispose','m1')");const first=a.calls.at(-1);assert.equal(first.path,'/v1/projects/p1/machines/m1/checkpoint-cold-dispose');a.responses.push({status:503,ok:false,json:async()=>({error:'temporarily_unavailable'})});await a.run('sendMachine()');assert.equal(a.calls.at(-1).options.body,first.options.body);
 a.run("machineRequest=null;machines[0].cold_pending=false;machines[0].desired_state='suspended';machines[0].observed_state='cold_disposed';renderMachines();globalThis.confirmation='';window.confirm=m=>{confirmation=m;return false;}");assert.match(allText(a.get('machine-list')),/source checkpoint and disks remain retained/);assert.doesNotMatch(allText(a.get('machine-list')),/Idle and wake|pending or uncertain|current stopped machine/);await a.run("beginMachine('checkpoint-delete','m1')");assert.match(a.run('confirmation'),/Delete this machine and its retained disks/);assert.doesNotMatch(a.run('confirmation'),/will be preserved/);
 a.run("machines[0].desired_state='deleted';machines[0].observed_state='deleted';machines[0].cold_source_held=false;renderMachines()");assert.doesNotMatch(allText(a.get('machine-list')),/Delete the stopped current machine/);
 const viewer=await machineApp(false);viewer.run("machines=[{id:'m1',cold_pending:true,desired_state:'running',observed_state:'pending'}];renderMachines()");assert.doesNotMatch(allText(viewer.get('machine-list')),/Dispose cold preparation/);const count=viewer.calls.length;await viewer.run("beginMachine('checkpoint-cold-dispose','m1')");assert.equal(viewer.calls.length,count);
});

test('uncertain cold launch recovery requires explicit discard acknowledgment and preserves source debt',async()=>{
 const a=await machineApp();a.run("machines=[{id:'m1',cold_pending:true,cold_recovered:true,cold_source_held:true,desired_state:'running',observed_state:'pending'}];renderMachines();window.confirm=()=>false");assert.match(allText(a.get('machine-list')),/Recover dead uncertain cold launch/);assert.match(allText(a.get('machine-list')),/Live or unproven executors remain held/);const before=a.calls.length;await a.run("beginMachine('checkpoint-cold-recover-uncertain','m1')");assert.equal(a.calls.length,before);
 a.run('window.confirm=()=>true');a.responses.push({status:503,ok:false,json:async()=>({error:'temporarily_unavailable'})});await a.run("beginMachine('checkpoint-cold-recover-uncertain','m1')");const first=a.calls.at(-1);assert.equal(first.path,'/v1/projects/p1/machines/m1/checkpoint-cold-recover-uncertain');assert.equal(JSON.parse(first.options.body).acknowledge_target_data_loss,true);a.responses.push({status:503,ok:false,json:async()=>({error:'temporarily_unavailable'})});await a.run('sendMachine()');assert.equal(a.calls.at(-1).options.body,first.options.body);
 a.run("machineRequest=null;machines[0].cold_pending=false;machines[0].desired_state='suspended';machines[0].observed_state='cold_target_recovered';renderMachines()");assert.match(allText(a.get('machine-list')),/dead cold target and its disk changes were recovered and removed/);assert.doesNotMatch(allText(a.get('machine-list')),/without a launch|Idle and wake|current stopped machine/);for(const action of ['start','stop','delete','checkpoint-cold-recover-uncertain'])assert.equal(a.run(`machineActionAllowed(machines[0],'${action}')`),false);assert.equal(a.run("machineActionAllowed(machines[0],'checkpoint-delete')"),true);
 const viewer=await machineApp(false);viewer.run("machines=[{id:'m1',cold_pending:true,desired_state:'running',observed_state:'pending'}];renderMachines()");assert.doesNotMatch(allText(viewer.get('machine-list')),/Recover dead uncertain cold launch/);
});

 test('collected cold owner can restart and later checkpoint cleanup is final',async()=>{
 const a=await machineApp();a.run("machines=[{id:'m1',cold_recovered:true,cold_source_held:false,checkpoint_held:false,desired_state:'stopped',observed_state:'stopped',runtime_stopped_at:'2026-01-01T00:00:00Z'}];renderMachines()");assert.equal(a.run("machineActionAllowed(machines[0],'start')"),true);
 a.run("machines[0].checkpoint_held=true;renderMachines()");assert.equal(a.run("machineActionAllowed(machines[0],'delete')"),false);assert.equal(a.run("machineActionAllowed(machines[0],'checkpoint-delete')"),true);assert.match(allText(a.get('machine-list')),/Delete checkpoint machine/);
 a.run("globalThis.confirmation='';window.confirm=message=>{confirmation=message;return false;}");await a.run("beginMachine('checkpoint-delete','m1')");assert.match(a.run('confirmation'),/Delete this machine/);assert.doesNotMatch(a.run('confirmation'),/will be preserved/);
 });

test('contained recovery explicitly authorizes termination and preserves exact retry',async()=>{
 const a=await machineApp();a.run("machines=[{id:'m1',cold_pending:true,desired_state:'running',observed_state:'pending'}];renderMachines();window.confirm=()=>false");assert.match(allText(a.get('machine-list')),/Terminate contained uncertain launch/);const before=a.calls.length;await a.run("beginMachine('checkpoint-cold-recover-contained','m1')");assert.equal(a.calls.length,before);
 a.run('window.confirm=()=>true');a.responses.push({status:503,ok:false,json:async()=>({error:'temporarily_unavailable'})});await a.run("beginMachine('checkpoint-cold-recover-contained','m1')");const first=a.calls.at(-1);assert.equal(first.path,'/v1/projects/p1/machines/m1/checkpoint-cold-recover-contained');const body=JSON.parse(first.options.body);assert.equal(body.acknowledge_termination,true);assert.equal(body.acknowledge_target_data_loss,true);a.responses.push({status:503,ok:false,json:async()=>({error:'temporarily_unavailable'})});await a.run('sendMachine()');assert.equal(a.calls.at(-1).options.body,first.options.body);
 a.run("machineRequest=null;machines[0].cold_pending=false;machines[0].desired_state='suspended';machines[0].observed_state='cold_contained_recovered';renderMachines()");assert.match(allText(a.get('machine-list')),/contained launch was terminated/);assert.doesNotMatch(allText(a.get('machine-list')),/without a launch|Idle and wake/);assert.equal(a.run("machineActionAllowed(machines[0],'checkpoint-delete')"),true);
 const viewer=await machineApp(false);viewer.run("machines=[{id:'m1',cold_pending:true,desired_state:'running',observed_state:'pending'}];renderMachines()");assert.doesNotMatch(allText(viewer.get('machine-list')),/Terminate contained uncertain launch/);
});
test('publication delete requires its own confirmation and undo uses the revoke route',async()=>{
 const a=app();await settle();a.run("canManage=true;projectID='p1';recoveryData={snapshots:[],publications:[{publication:{id:'pub1',state:'released'},storage_label:'Local',remote_reserved_mib:1,staging_reserved_mib:0,source_reference_held:false,restore_references:0,actions:{restore:{eligible:true},cancel:{eligible:false},delete:{eligible:true},'delete-revoke':{eligible:false,reason:'none'}}}],restores:[]};renderRecovery()");
 const item=a.get('recovery-list').children[0];const labels=item.children.filter(c=>c.listeners?.click).map(c=>c.textContent);
 assert.deepEqual(labels,['Restore','Cancel','Delete','Undo delete']);
 a.run("globalThis.confirmation='';window.confirm=m=>{confirmation=m;return false;}");const before=a.calls.length;
 await a.run("beginRecovery('delete','/v1/projects/p1/publications/pub1/delete',{eligible:true})");assert.equal(a.calls.length,before);assert.match(a.run('confirmation'),/undo the deletion until collection starts/);
 a.run('window.confirm=()=>true');a.responses.push({status:503,ok:false,json:async()=>({error:'temporarily_unavailable'})});
 await a.run("beginRecovery('delete','/v1/projects/p1/publications/pub1/delete',{eligible:true})");const first=a.calls.at(-1);assert.equal(first.path,'/v1/projects/p1/publications/pub1/delete');
 a.responses.push({status:503,ok:false,json:async()=>({error:'temporarily_unavailable'})});await a.run('sendRecovery()');assert.equal(a.calls.at(-1).options.body,first.options.body);
 a.run("recoveryRequest=null;window.confirm=()=>{throw new Error('undo must not ask')}");a.responses.push(ok({tombstone:{},replayed:false}));
 await a.run("beginRecovery('delete-revoke','/v1/projects/p1/publications/pub1/delete-revoke',{eligible:true})");assert.equal(a.calls.at(-1).path,'/v1/projects/p1/publications/pub1/delete-revoke');
});
test('the product name in the page and the setup title is Shapebox',async()=>{
 assert.match(page,/<title>Shapebox<\/title>/);assert.match(page,/class="brand">Shapebox<\/a>/);
 assert.doesNotMatch(assetsGo,/agents[- ]cloud/i);
 const a=app(false,'/setup');await settle();
 assert.equal(a.get('title').textContent,'Set up Shapebox');
});

test('machine inventory separates deleted history, pages by cursor and resets for another project',async()=>{
 const a=await machineApp();
 assert.equal(a.calls.at(-1).path,'/v1/projects/p1/machines?view=active&limit=100');
 const response=(id,next_after)=>a.responses.push(ok({templates:[template],can_manage:true}),ok({machines:[{...machine,id,observed_state:'deleted',desired_state:'deleted'}],next_after}));
 a.get('machine-view').value='history';
 response('d1','d1');await a.get('machine-view').listeners.change();
 assert.equal(a.get('machine-next').disabled,false);
 response('d2');await a.get('machine-next').listeners.click();
 assert.equal(a.calls.at(-1).path,'/v1/projects/p1/machines?view=history&limit=100&after=d1');
 assert.equal(a.get('machine-next').disabled,true);
 assert.equal(a.run('machines[0].id'),'d2');
 response('d1','d1');await a.get('machine-previous').listeners.click();
 assert.equal(a.calls.at(-1).path,'/v1/projects/p1/machines?view=history&limit=100');
 response('d2');await a.get('machine-next').listeners.click();
 a.responses.push(ok({templates:[],can_manage:false}),ok({machines:[]}));await a.run("selectProject('p2')");
 assert.equal(a.calls.at(-1).path,'/v1/projects/p2/machines?view=active&limit=100');
 assert.equal(a.get('machine-previous').disabled,true);
});
