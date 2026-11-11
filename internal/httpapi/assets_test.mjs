import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import vm from 'node:vm';
const source=readFileSync(new URL('./assets.go',import.meta.url),'utf8').split('const script = `')[1].split('`')[0];
class Element {
 constructor(){this.value='';this.hidden=false;this.disabled=false;this.textContent='';this.children=[];this.listeners={};}
 append(...children){this.children.push(...children);}
 replaceChildren(...children){this.children=children;}
 setAttribute(){} focus(){} addEventListener(name,fn){this.listeners[name]=fn;}
}
function app(){
 const elements=new Map(),calls=[],responses=[];
 const get=id=>{if(!elements.has(id))elements.set(id,new Element());return elements.get(id);};
 const context=vm.createContext({AbortController,document:{getElementById:get,createElement:()=>new Element()},location:{pathname:'/login',assign(){}},history:{replaceState(){}},window:{addEventListener(){},confirm:()=>true},setTimeout:()=>1,clearTimeout(){},crypto:{randomUUID:()=> 'stable-key'},fetch:async(path,options)=>{calls.push({path,options});return responses.shift()||{status:401,ok:false,json:async()=>({error:'unauthorized'})};}});
 vm.runInContext(source,context);
 return {get,calls,responses,run:code=>vm.runInContext(code,context)};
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
