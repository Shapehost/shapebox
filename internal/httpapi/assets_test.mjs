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
function app(withEvents=false,pathname='/login',initialResponses=[]){
 const elements=new Map(),calls=[],responses=[...initialResponses],streams=[],timers=[];let now=0;class ClockDate extends Date{static now(){return now;}}
 class FakeEventSource{constructor(url){this.url=url;this.handlers={};this.readyState=1;this.closed=false;streams.push(this);}addEventListener(name,fn){this.handlers[name]=fn;}close(){this.closed=true;this.readyState=2;}}
 const get=id=>{if(!elements.has(id))elements.set(id,new Element());return elements.get(id);};
 const context=vm.createContext({AbortController,Date:ClockDate,btoa:value=>Buffer.from(value).toString('base64'),...(withEvents?{EventSource:FakeEventSource}:{}),document:{getElementById:get,createElement:()=>new Element()},location:{pathname,assign(){}},history:{replaceState(){}},window:{addEventListener(){},confirm:()=>true},setTimeout:(fn,ms)=>{timers.push({fn,ms,due:now+ms,active:true});return timers.length;},clearTimeout(id){if(timers[id-1])timers[id-1].active=false;},crypto:{randomUUID:()=> 'stable-key'},fetch:async(path,options)=>{if(path.endsWith('/snapshot-recovery?restore_page=1'))return {status:200,ok:true,json:async()=>({project_id:path.split('/')[3],snapshots:[],publications:[],restores:[]})};calls.push({path,options});return responses.shift()||{status:401,ok:false,json:async()=>({error:'unauthorized'})};}});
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
 assert.equal(b.get('nodes').children.length,0);
 assert.match(b.get('nodes-message').textContent,/unavailable/i);
});

test('host inventory follows bytewise node order within and across pages',async()=>{
 const a=app();await settle();a.run('admin=true');
 const ids=['1','A1','B2','a-1','a_1','b'.repeat(128)];
 const rows=ids.map(id=>({id,pool:'lab',state:'Validating'}));
 a.responses.push(ok({nodes:rows.slice(0,3),next_after:'B2'}),ok({nodes:rows.slice(3),next_after:''}));
 await a.run('refreshNodes()');
 assert.equal(a.calls.at(-1).path,'/v1/nodes?limit=500&after=B2');
 assert.deepEqual(a.get('nodes').children.map(item=>item.children[0].textContent),ids);
});

test('host inventory rejects invalid IDs and out-of-order rows without exposing a partial list',async()=>{
 for(const ids of [['_bad'],['-bad'],['node/1'],['x'.repeat(129)],['b','a'],['b','b'],['a','A']]){
  const a=app();await settle();a.run('admin=true');
  a.responses.push(ok({nodes:ids.map(id=>({id}))}));
  await a.run('refreshNodes()');
  assert.match(a.get('nodes-message').textContent,/unavailable/i);
  assert.equal(a.get('nodes').children.length,0);
 }
 for(const id of ['A1','B2']){
  const a=app();await settle();a.run('admin=true');
  a.responses.push(ok({nodes:[{id:'B2'}],next_after:'B2'}),ok({nodes:[{id},{id:'a1'}]}));
  await a.run('refreshNodes()');
  assert.equal(a.calls.at(-1).path,'/v1/nodes?limit=500&after=B2');
  assert.match(a.get('nodes-message').textContent,/unavailable/i);
  assert.equal(a.get('nodes').children.length,0);
 }
});

test('host refresh retires old data and pending confirmation even if the second page fails',async()=>{
 const a=app();await settle();a.run('admin=true');
 a.responses.push(ok({nodes:[{id:'a',state:'Ready',pool:'lab'}]}));
 await a.run('refreshNodes()');
 a.get('nodes').children[0].children[3].listeners.click();
 let release;const pending=new Promise(resolve=>{release=resolve;});
 a.responses.push(ok({nodes:[{id:'b'}],next_after:'b'}),pending);
 const refreshing=a.run('refreshNodes()');await settle();
 assert.equal(a.get('nodes').children.length,0);
 assert.equal(a.get('revoke-confirmation').hidden,true);
 assert.match(a.get('nodes-message').textContent,/refreshing/i);
 release({status:503,ok:false,json:async()=>({error:'temporarily_unavailable'})});
 await refreshing;
 assert.equal(a.get('nodes').children.length,0);
 assert.match(a.get('nodes-message').textContent,/unavailable/i);
 assert.equal(a.get('refresh-nodes').disabled,false);
 a.responses.push(ok({nodes:[]}));await a.run('refreshNodes()');
 assert.equal(a.get('nodes-message').textContent,'No hosts have enrolled.');
});

test('host inventory rejects malformed pages and an unfinished 200th page',async()=>{
 const a=app();await settle();a.run('admin=true');
 for(const part of [{},{nodes:null},{nodes:[],next_after:'a'},{nodes:[{id:'a'}],next_after:'b'},{nodes:[{id:'a'}],next_after:1}]){
  a.responses.push(ok(part));await a.run('refreshNodes()');
  assert.match(a.get('nodes-message').textContent,/unavailable/i);
  assert.equal(a.get('nodes').children.length,0);
 }
 const before=a.calls.length;
 for(let i=100;i<300;i++)a.responses.push(ok({nodes:[{id:String(i)}],next_after:String(i)}));
 await a.run('refreshNodes()');
 assert.equal(a.calls.length-before,200);
 assert.equal(a.get('nodes').children.length,0);
 assert.match(a.get('nodes-message').textContent,/unavailable/i);
});

test('late host pages cannot replace a newer completed refresh',async()=>{
 const a=app();await settle();a.run('admin=true');
 let release;const pending=new Promise(resolve=>{release=resolve;});
 a.responses.push(pending,ok({nodes:[{id:'current'}]}));
 const old=a.run('refreshNodes()');await settle();await a.run('refreshNodes()');
 release(ok({nodes:[{id:'old'}]}));await old;
 assert.equal(a.get('nodes').children[0].children[0].textContent,'current');
 assert.equal(a.get('nodes-message').textContent,'Inventory refreshed.');
});

const template={id:'t1',spec:{name:'Linux',vcpus:1,memory_mib:128,network_mode:'restricted_ipv4_egress',overhead_mib:64,disk_mib:256}};
const machine={id:'m1',project_id:'p1',template_id:'t1',generation:2,desired_state:'running',observed_state:'stopped',runtime_current:false};
async function machineApp(manage=true){const a=app();await settle();a.responses.push(ok({templates:[template],can_manage:manage}),ok({machines:[{...machine}]}));await a.run("selectProject('p1')");return a;}
const allText=element=>[element.textContent,...element.children.map(allText)].join(' ');
test('machine inventory distinguishes a reported VM exit from the last running observation',async()=>{
 const reported='2026-12-14T12:34:56Z';
 for(const current of [true,false]){
  const a=await machineApp();
  const running={...machine,observed_state:'running',runtime_current:current};
  const refresh=async m=>{
   a.responses.push(ok({templates:[template],can_manage:true}),ok({machines:[m]}));
   await a.run('refreshMachines()');
   const row=a.get('machine-list').children[0];
   return {fields:allText(row.children[1]),stop:row.children.find(b=>b.textContent==='Stop machine')};
  };
  const before=await refresh(running);
  assert.doesNotMatch(before.fields,/VM process exit/);
  const after=await refresh({...running,vmm_exit:{class:'oom_killed_own_limit',reported_at:reported}});
  assert.match(after.fields,/Observed running/);
  assert.match(after.fields,/VM process exit reported/);
  assert.match(after.fields,/machine reached its memory limit/);
  assert.ok(after.fields.includes('Exit reported at '+new Date(reported).toLocaleString()));
  assert.doesNotMatch(after.fields,/Runtime evidence Current/);
  assert.match(after.fields,/does not restart the machine or release capacity/);
  assert.equal(before.stop.disabled,!current);
  assert.equal(after.stop.disabled,before.stop.disabled);
  const next=await refresh({...running,generation:running.generation+1});
  assert.doesNotMatch(next.fields,/VM process exit|Exit reported at/);
  assert.match(next.fields,current?/Runtime evidence Current/:/Runtime evidence Not current/);
  assert.equal(a.calls.some(c=>c.options.method==='POST'),false);
 }
});
test('viewers see bounded exit reasons, including on stopped machines without a running warning',async()=>{
 const a=await machineApp(false);
 for(const [cause,reason] of [
  ['oom_killed_ancestor','Memory pressure outside the machine'],
  ['requested_stop','Stop requested'],
  ['signaled','Terminated by a signal'],
  ['exited','Process exited'],
  ['unknown','Cause unknown'],
  ['constructor','Cause unknown'],
  ['unrecognized <input>','Cause unknown']
 ]){
  a.run(`machines[0].vmm_exit={class:${JSON.stringify(cause)},reported_at:'invalid'};renderMachines()`);
  const row=a.get('machine-list').children[0];
  const fields=allText(row.children[1]);
  assert.ok(fields.includes('VM process exit '+reason));
  assert.match(fields,/Exit reported at Unknown/);
  assert.doesNotMatch(fields,/VM process exit reported|unrecognized|constructor/);
  assert.equal(row.children.find(b=>b.textContent==='Stop machine').disabled,true);
 }
});
test('machine lost POST reply locks selectors and retries exact body and key',async()=>{
 const a=await machineApp();a.responses.push({status:503,ok:false,json:async()=>({error:'temporarily_unavailable'})});await a.run("beginMachine('create')");
 const original=a.calls.at(-1);assert.equal(a.get('project-select').disabled,true);assert.equal(a.get('machine-template').disabled,true);
 a.get('machine-template').value='other-template';a.get('project-select').value='p2';a.get('project-select').listeners.change();assert.equal(a.run('projectID'),'p1');
 a.responses.push(ok({machine:{...machine,operation_id:'op1',current_operation_id:'op1'}}),ok({templates:[template],can_manage:true}),ok({machines:[{...machine,lifecycle_operation_id:'op1'}]}),ok({ProjectID:'p1',ID:'op1',Status:'pending',ObservedState:{}}));await a.run('sendMachine()');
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
 const a=await machineApp();const hostile='<img src=x onerror=alert(1)>';a.run("operationID='op1'");a.responses.push(ok({templates:[{...template,spec:{...template.spec,name:hostile}}],can_manage:true}),ok({machines:[{...machine,node_id:hostile}]}),ok({ProjectID:'p1',ID:'op1',Status:'failed',ObservedState:{error:hostile}}));await a.run('refreshMachines()');assert.ok(a.get('machine-list').children[0].children[1].children.some(field=>field.textContent===hostile));assert.match(a.get('machine-operation').textContent,/failed/);assert.match(a.get('machine-operation').textContent,/<img/);assert.equal(a.run('operationDone'),true);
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
 a.responses.push(ok({templates:[template],can_manage:false}),ok({machines:[listed]}),ok({ProjectID:'p1',ID:'stop-op',Status:'failed',ObservedState:{error:'stop failed'}}));await view.listeners.click();assert.match(a.get('machine-operation').textContent,/Lifecycle operation stop-op: failed/);assert.equal(a.calls.at(-1).path,'/v1/projects/p1/operations/stop-op');assert.doesNotMatch(a.get('machine-operation').textContent,/create-op/);
});
test('new incarnation replaces selected operation and fences its late response',async()=>{
 const a=await machineApp();const old={...machine,generation:1,lifecycle_operation_id:'old-op'};a.responses.push(ok({templates:[template],can_manage:true}),ok({machines:[old]}));await a.run('refreshMachines()');let release;a.responses.push(ok({templates:[template],can_manage:true}),ok({machines:[old]}),{status:200,ok:true,json:()=>new Promise(r=>release=r)});const pending=a.run("viewMachineOperation('m1','old-op')");await settle();const current={...machine,generation:2,lifecycle_operation_id:'new-op'};a.responses.push(ok({templates:[template],can_manage:true}),ok({machines:[current]}),ok({ProjectID:'p1',ID:'new-op',Status:'pending',ObservedState:{}}));await a.run('refreshMachines()');release({Status:'succeeded',ObservedState:{}});await pending;assert.match(a.get('machine-operation').textContent,/new-op: pending/);assert.doesNotMatch(a.get('machine-operation').textContent,/succeeded/);assert.equal(a.run('selectedMachineID'),'m1');assert.equal(a.run('selectedGeneration'),2);
});

for(const action of ['create','start']){
 test(action+' checks the project and requested target before following the new incarnation',async()=>{
  const a=await machineApp();
  a.run("machines[0].desired_state='stopped';machines[0].runtime_stopped_at='2026-11-11T10:00:00Z';renderMachines()");
  const m={...machine,operation_id:action==='start'?'original':'new',current_operation_id:'new',lifecycle_operation_id:'new'};
  a.responses.push(ok({machine:{...m,project_id:'foreign'}}));
  await a.run("beginMachine('"+action+"','m1')");
  const first=a.calls.at(-1);
  assert.equal(first.options.method,'POST');
  for(const bad of [{...m,id:'other',template_id:'wrong'},{...m,current_operation_id:'original'},{...m,current_operation_id:null}]){
   assert.equal(a.run('operationID'),'');
   a.responses.push(ok({machine:bad}));await a.run('sendMachine()');
   assert.equal(a.calls.at(-1).options.body,first.options.body);
   assert.match(a.get('machine-message').textContent,/Retry/);
  }
  a.responses.push(ok({machine:m,replayed:true}),ok({templates:[template],can_manage:true}),ok({machines:[]}),ok({ProjectID:'p1',ID:'new',Status:'pending'}));
  await a.run('sendMachine()');
  assert.equal(a.calls.at(-1).path,'/v1/projects/p1/operations/new');
  assert.equal(a.run('machineRequest'),null);
 });
}

for(const action of ['stop','delete']){
 test(action+' only follows a verified admission and retries the original key',async()=>{
  const a=await machineApp();
  a.run("machines[0].runtime_stopped_at='2026-11-11T10:00:00Z';renderMachines()");
  const field=action==='stop'?'stop':'deletion',op=action+'-op';
  const accepted={machine_id:'m1',operation_id:op,create_operation_id:'create'};
  const before=a.calls.length;
  a.responses.push(ok({[field]:{...accepted,machine_id:'foreign'}}));
  await a.run("beginMachine('"+action+"','m1')");
  const first=a.calls.at(-1);
  assert.equal(first.path,'/v1/projects/p1/machines/m1/'+action);
  assert.match(a.get('machine-message').textContent,/Retry the same request/);
  const retry=a.get('retry-machine').listeners.click;
  const failures=[
   ok({[field]:accepted,replayed:null}),
   ok({[field]:{...accepted,operation_id:'create'}}),
   ok({[field]:{...accepted,operation_id:'bad/id'}}),
   ok({[field]:{...accepted,create_operation_id:null}}),
   ok({[field]:accepted,machine:{id:'foreign',operation_id:'foreign'}}),
   ok({[action==='stop'?'deletion':'stop']:accepted}),
   {status:408,ok:false,json:async()=>({error:'timeout'})},
   {status:429,ok:false,json:async()=>({error:'try_later'})}
  ];
  for(const reply of failures){
   assert.equal(a.get('retry-machine').disabled,false);
   a.responses.push(reply);await retry();
   assert.equal(a.run('operationID'),'');
   assert.equal(a.get('project-select').disabled,true);
   assert.doesNotMatch(a.get('machine-operation').textContent,/accepted|foreign/);
  }
  const rows=action==='delete'?[]:[{...machine,desired_state:'stopped',lifecycle_operation_id:op}];
  a.responses.push(ok({[field]:accepted,replayed:true}),ok({templates:[template],can_manage:true}),ok({machines:rows}),ok({ProjectID:'p1',ID:op,Status:'succeeded'}));
  await retry();
  const posts=a.calls.slice(before,-3);
  assert.equal(posts.length,failures.length+2);
  for(const post of posts){
   assert.equal(post.options.method,'POST');
   assert.equal(post.path,first.path);
   assert.equal(post.options.body,first.options.body);
  }
  assert.equal(a.calls.at(-1).path,'/v1/projects/p1/operations/'+op);
  assert.equal(a.get('project-select').disabled,false);
  assert.equal(a.run('machineRequest'),null);
  assert.match(a.get('machine-operation').textContent,new RegExp(op+': succeeded'));
 });
}

test('confirmed stopped runtime can reconcile desired running through Stop before cold Start',async()=>{
 const a=await machineApp();const stopped={...machine,desired_state:'running',observed_state:'stopped',runtime_current:false,runtime_stopped_at:'2026-11-11T10:00:00Z'};
 a.responses.push(ok({templates:[template],can_manage:true}),ok({machines:[stopped]}));await a.run('refreshMachines()');
 const buttons=a.get('machine-list').children[0].children;assert.equal(buttons.find(c=>c.textContent==='Stop machine').disabled,false);assert.equal(buttons.find(c=>c.textContent==='Start machine').disabled,true);
 a.responses.push(ok({stop:{machine_id:'m1',operation_id:'recovery-stop',create_operation_id:'create'}}),ok({templates:[template],can_manage:true}),ok({machines:[{...stopped,desired_state:'stopped',lifecycle_operation_id:'recovery-stop'}]}),ok({ProjectID:'p1',ID:'recovery-stop',Status:'succeeded',ObservedState:{}}));await a.run("beginMachine('stop','m1')");
 const request=a.calls.find(c=>c.options.method==='POST');assert.equal(request.path,'/v1/projects/p1/machines/m1/stop');assert.equal(a.get('machine-list').children[0].children.find(c=>c.textContent==='Start machine').disabled,false);
});

async function watchedApp(initial='running'){const a=app(true);await settle();const m={...machine,desired_state:'running',observed_state:'running',runtime_current:true,lifecycle_operation_id:'op1'};a.responses.push(ok({templates:[template],can_manage:true}),ok({machines:[m]}));await a.run("selectProject('p1')");queueWatch(a,m,initial);await a.run("viewMachineOperation('m1','op1')");return {a,m};}
function queueWatch(a,m,status='running'){a.responses.push(ok({templates:[template],can_manage:true}),ok({machines:[m]}),ok({ProjectID:'p1',ID:m.lifecycle_operation_id,Status:status,ObservedState:{}}));}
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

test('terminal reveal scrolls and focuses a control without activating a shell',async()=>{const a=app();await settle();let scrolled=0,focused='';a.get('terminal-panel').scrollIntoView=options=>{assert.equal(options.block,'start');assert.equal(options.behavior,'instant');scrolled++};a.get('terminal-new').focus=options=>{assert.equal(options.preventScroll,true);focused='new'};a.get('terminal-reconnect').focus=options=>{assert.equal(options.preventScroll,true);focused='reconnect'};a.get('terminal-reconnect').disabled=true;const before=a.calls.length;a.run('revealTerminalPanel()');assert.equal(focused,'new');a.get('terminal-reconnect').disabled=false;a.run('revealTerminalPanel()');assert.equal(focused,'reconnect');assert.equal(scrolled,2);assert.equal(a.calls.length,before)});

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
 await a.run("beginRecovery('delete-revoke','/v1/projects/p1/publications/pub1/delete-revoke',{eligible:true},'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa')");assert.equal(a.calls.at(-1).path,'/v1/projects/p1/publications/pub1/delete-revoke');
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

test('machine inventory refuses a mixed project, wrong view or repeated page without exposing rows',async()=>{
 for(const bad of [
  {machines:[machine,{...machine,id:'m2',project_id:'other',node_id:'unrelated-host'}]},
  {machines:[{...machine,observed_state:'deleted'}]},
  {machines:[machine,machine]},
  {machines:[{...machine,id:'<img src=x onerror=alert(1)>'}]},
  {machines:[{...machine,id:'_invalid'}]},
  {machines:[{...machine,id:'-invalid'}]},
  {machines:[{...machine,id:'m/other'}]},
  {machines:[{...machine,id:'m/other'},{...machine,id:'z'}],next_after:'z'},
  {machines:[machine],next_after:null},
  {machines:[machine],next_after:'other'}
 ]){
  const a=await machineApp();
  a.responses.push(ok({templates:[template],can_manage:true}),ok(bad));
  await a.run('refreshMachines()');
  assert.match(a.get('machine-message').textContent,/invalid machine page/);
  assert.equal(a.run('machines.length'),0);
  assert.equal(a.get('machine-next').disabled,true);
  assert.equal(a.get('create-machine').disabled,true);
  assert.doesNotMatch(allText(a.get('machine-list')),/unrelated-host/);
 }
});

test('pending deletion retains reservation visibility and SSE follows the operation after the active row disappears',async()=>{
 const {a,m}=await watchedApp();
 const prior=a.streams[0];
 const deleting={...m,desired_state:'deleted',runtime_current:false,checkpoint_held:true,cold_source_held:true,lifecycle_operation_id:'delete-op'};
 queueWatch(a,deleting,'pending');
 await a.run('refreshMachines()');
 assert.equal(prior.closed,true);
 const text=allText(a.get('machine-list'));
 assert.match(text,/Checkpoint reservation Held/);
 assert.match(text,/Cold recovery source disk Held/);
 assert.match(text,/Not current/);
 const stream=a.streams[1];
 a.responses.push(ok({templates:[template],can_manage:true}),ok({machines:[]}),ok({ProjectID:'p1',ID:'delete-op',Status:'succeeded'}));
 notify(stream,0,'delete-op');
 await settle();
 assert.equal(stream.closed,true);
 assert.match(a.get('machine-operation').textContent,/delete-op: succeeded/);
 assert.equal(a.run('machines.length'),0);
 const count=a.calls.length;
 notify(prior,0);
 notify(stream,1,'delete-op');
 await settle();
 assert.equal(a.calls.length,count);
});

test('foreign operation snapshots cannot complete an SSE watch or display unrelated status',async()=>{
 for(const wrong of [{ProjectID:'other',ID:'op1'},{ProjectID:'p1',ID:'other'}]){
  const {a,m}=await watchedApp();
  a.responses.push(ok({templates:[template],can_manage:true}),ok({machines:[m]}),ok({...wrong,Status:'succeeded',ObservedState:{marker:'unrelated'}}));
  notify(a.streams[0]);
  await settle();
  assert.equal(a.streams[0].closed,true);
  assert.equal(a.run('operationDone'),false);
  assert.match(a.get('machine-operation').textContent,/could not be verified/);
  assert.doesNotMatch(a.get('machine-operation').textContent,/unrelated|succeeded/);
 }
});
test('a damaged snapshot keeps its holds visible without disabling its healthy neighbor',async()=>{
 const a=app();await settle();
 a.run(`canManage=true;projectID='p1';
 const blocked={eligible:false,reason:'The snapshot manifest failed validation.'};
 const pair={local_reserved_mib:256,restore_references:1,transfer_references:1};
 recoveryData={snapshots:[
  {...pair,snapshot:{id:'damaged',state:'ready'},manifest_invalid:true,consistency:'unknown',durability:'unknown',local_available:false,actions:{restore:blocked,delete:blocked,publish:blocked}},
  {...pair,snapshot:{id:'healthy',state:'ready'},local_available:true,consistency:'offline',durability:'local_ready',actions:{restore:{eligible:true}}}
 ],publications:[],restores:[]};renderRecovery()`);
 const [damaged,healthy]=a.get('recovery-list').children;
 assert.match(allText(damaged),/manifest failed validation/);
 assert.match(allText(damaged),/Current local reservation 256 MiB/);
 assert.match(allText(damaged),/Restore references 1 Transfer references 1/);
 const buttons=row=>row.children.filter(c=>c.listeners?.click);
 assert.deepEqual(buttons(damaged).map(button=>button.disabled),[true,true,true]);
 assert.equal(buttons(healthy)[0].disabled,false);
 const before=a.calls.length;
 for(const button of buttons(damaged))await button.listeners.click();
 assert.equal(a.calls.length,before);
});


test('standalone setup and local sign-in use separate forms without organization sign-in',async()=>{
 assert.match(page,/id="oidc-login"[^>]* hidden>/);
 for(const setup of [true,false]){
  const a=app(false,setup?'/setup':'/login',setup?[]:[ok({enabled:false})]);
  await settle();
  assert.equal(a.calls.filter(c=>c.path==='/v1/oidc/config').length,setup?0:1);
  if(setup){
   assert.equal(a.get('token').required,true);
   assert.equal(a.get('project').required,true);
   assert.equal(a.get('submit').textContent,'Create workspace');
  }else{
   assert.equal(a.get('oidc-login').hidden,true);
  }
  const input={email:'admin@example.test',password:'synthetic test input'};
  if(setup)Object.assign(input,{token:'setup fixture',project:'First project'});
  for(const [field,value] of Object.entries(input))a.get(field).value=value;
  await a.get('auth-form').listeners.submit({preventDefault(){}});
  const sent=a.calls.at(-1);
  assert.equal(sent.path,setup?'/v1/bootstrap':'/v1/login');
  assert.equal(sent.options.method,'POST');
  assert.deepEqual(JSON.parse(sent.options.body),input);
 }
});

test('a stream interruption cannot replace newer operation evidence with stale success',async()=>{
 for(const stale of [{Revision:1},{Revision:2},{},{Revision:-1}]){
  const {a,m}=await watchedApp(),stream=a.streams[0];
  const queue=change=>a.responses.push(ok({templates:[template],can_manage:true}),ok({machines:[m]}),ok({ProjectID:'p1',ID:'op1',Status:'running',Revision:2,...change}));
  queue({});notify(stream);await settle();
  queue({Status:'succeeded',Revision:undefined,...stale});stream.onerror();await settle();
  assert.equal(a.run('operationDone'),false);
  assert.match(a.get('machine-operation').textContent,/could not be verified/);
  assert.equal(stream.closed,true);
  queue({Status:'succeeded',Revision:3});await a.run('refreshMachines()');
  assert.match(a.get('machine-operation').textContent,/op1: succeeded/);
  assert.equal(a.run('operationDone'),true);
 }
});

test('snapshot revisions survive replay and restart at zero for a different operation',async()=>{
 const {a,m}=await watchedApp(),stream=a.streams[0];
 function snapshot(machine,Revision,Status){
  a.responses.push(ok({templates:[template],can_manage:true}),ok({machines:[machine]}),ok({ProjectID:'p1',ID:machine.lifecycle_operation_id,Revision,Status}));
 }
 snapshot(m,1,'running');await a.run('refreshMachines()');
 snapshot(m,1,'running');notify(stream,0);await settle();
 assert.equal(stream.closed,false);
 assert.match(a.get('machine-operation').textContent,/op1: running/);
 snapshot({...m,generation:2,lifecycle_operation_id:'op2'},0,'pending');await a.run('refreshMachines()');
 assert.equal(stream.closed,true);
 assert.match(a.get('machine-operation').textContent,/op2: pending/);
});

test('after setup the same page can sign in again without a bootstrap token',async()=>{
 for(const exit of ['password-change','projects-expired','existing-workspace']){
  const session={user:{platform_admin:true,email:'admin@example.test'}};
  const existing=exit==='existing-workspace';
  const after=[ok({enabled:false})];
  if(exit==='projects-expired')after.push({status:401,ok:false,json:async()=>({error:'unauthorized'})});
  else after.push(ok({projects:[]}),ok({nodes:[]}));
  const a=app(false,'/setup',existing?[ok(session),...after]:[]);
  if(exit==='password-change')a.run(readFileSync(new URL('./account_ui.js',import.meta.url),'utf8').replace('export class','class'));
  await settle();
  if(!existing){
   a.get('email').value=session.user.email;
   a.get('project').value='First project';
   a.get('token').value='setup fixture';
   a.get('password').value='initial synthetic input';
   a.responses.push(ok(session),...after);
   await a.get('auth-form').listeners.submit({preventDefault(){}});
   await settle();
  }
  if(exit==='password-change'){
   a.get('account-current').value='initial synthetic input';
   a.get('account-new').value=a.get('account-confirm').value='new synthetic input';
   a.responses.push(ok({}));
   await a.run('accountPassword.change()');
   assert.equal(a.calls.at(-1).path,'/v1/account/password');
   assert.match(a.get('message').textContent,/Sign in with your new password/);
  }else if(existing)a.run("accountSignOut('Sign in again.')");
  assert.equal(a.get('auth-form').hidden,false);
  assert.equal(a.get('workspace').hidden,true);
  assert.equal(a.get('title').textContent,'Sign in to your workspace');
  assert.equal(a.get('submit').textContent,'Sign in');
  assert.equal(a.get('password').autocomplete,'current-password');
  assert.equal(a.get('password').value,'');
  for(const name of ['token','project']){
   assert.equal(a.get(name+'-field').hidden,true);
   assert.equal(a.get(name).required,false);
   assert.equal(a.get(name).value,'');
  }
  assert.equal(a.get('oidc-login').hidden,true);
  assert.equal(a.calls.filter(c=>c.path==='/v1/oidc/config').length,1);
  a.get('email').value=session.user.email;a.get('password').value='new synthetic input';
  assert.equal(a.responses.length,0);
  a.responses.push(ok(session),ok({projects:[]}),ok({nodes:[]}));
  const next=a.calls.length;
  await a.get('auth-form').listeners.submit({preventDefault(){}});
  assert.equal(a.get('workspace').hidden,false);
  const sent=a.calls[next];
  assert.equal(sent.path,'/v1/login');
  assert.deepEqual(JSON.parse(sent.options.body),{email:session.user.email,password:'new synthetic input'});
  assert.equal(a.calls.filter(c=>c.path==='/v1/bootstrap').length,existing?0:1);
 }
});

test('refused setup keeps the first workspace form available for correction',async()=>{
 const a=app(false,'/setup');await settle();
 a.responses.push({status:400,ok:false,json:async()=>({error:'invalid_request'})});
 await a.get('auth-form').listeners.submit({preventDefault(){}});
 assert.equal(a.get('submit').textContent,'Create workspace');
 assert.equal(a.get('token').required,true);
 assert.equal(a.get('project').required,true);
 assert.equal(a.get('password').autocomplete,'new-password');
 assert.equal(a.calls.filter(c=>c.path==='/v1/oidc/config').length,0);
});

test('SSE reconnect ignores the current cursor but closes and resyncs on an earlier one',async()=>{
 const {a,m}=await watchedApp(),stream=a.streams[0];
 for(const revision of [0,1]){
  queueWatch(a,m);notify(stream,revision);await settle();
 }
 queueWatch(a,m);stream.onerror();await settle();
 const before=a.calls.length;
 notify(stream,1);await settle();
 assert.equal(a.calls.length,before);
 assert.equal(stream.closed,false);
 queueWatch(a,m,'succeeded');notify(stream,0);await settle();
 assert.equal(stream.closed,true);
 assert.match(a.get('machine-message').textContent,/history could not be verified/);
 assert.equal(a.calls.at(-1).path,'/v1/projects/p1/operations/op1');
 assert.match(a.get('machine-operation').textContent,/succeeded/);
 assert.equal(a.streams.length,1);
});

test('SSE validates the original four fields before deduplicating a notification',async()=>{
 const good=String.raw`{ "created_at" : "2026-11-11T12:00:00.123456+01:00", "type":"operation.requested", "\u0072evision":0, "operation_id":"op\u0031" }`;
 const event=data=>({data,lastEventId:'v1:cDE:b3Ax:0'});
 for(const extra of [
  '"revision":1',String.raw`"\u0072evision":0`,'"operation_id":"other"',
  '"created_at":null','"type":"operation.transitioned"',
  String.raw`"type":{"hidden":"escaped \" : \""}`,
 ]){
  const {a,m}=await watchedApp(),stream=a.streams[0];
  queueWatch(a,m);stream.handlers.operation(event(good));await settle();
  assert.equal(stream.closed,false);
  assert.equal(a.run('operationEvents.revision'),0);
  const calls=a.calls.length;
  stream.handlers.operation(event(good));await settle();
  assert.equal(a.calls.length,calls);
  queueWatch(a,m);
  const malformed=good.replace('{','{'+extra+',');
  assert.deepEqual(JSON.parse(malformed),JSON.parse(good),'duplicate must collapse to a plausible notification');
  stream.handlers.operation(event(malformed));await settle();
  assert.equal(stream.closed,true,extra);
  assert.match(a.get('machine-message').textContent,/history could not be verified/);
  assert.equal(a.calls.at(-1).path,'/v1/projects/p1/operations/op1');
  assert.equal(a.run('operationDone'),false);
  queueWatch(a,m);a.get('refresh-machines').listeners.click();await settle();
  assert.equal(a.streams.length,2);
  queueWatch(a,m,'succeeded');notify(a.streams[1]);await settle();
  assert.equal(a.run('operationDone'),true);
  assert.match(a.get('machine-operation').textContent,/succeeded/);
 }
});

function operationTimeEvent(created_at){
 const data=JSON.stringify({operation_id:'op1',type:'operation.requested',revision:0,created_at});
 return {data,lastEventId:'v1:cDE:b3Ax:0'};
}

test('SSE accepts leap days, fractional seconds and nonzero instants within the first millisecond',async()=>{
 for(const time of ['2000-02-29T23:59:59Z','2024-02-29T00:00:00.123456789-03:30',
                    '0001-01-01T01:00:00.000000001+01:00']){
  const {a,m}=await watchedApp(),stream=a.streams[0];
  queueWatch(a,m);stream.handlers.operation(operationTimeEvent(time));await settle();
  assert.equal(stream.closed,false,time);
  assert.equal(a.run('operationEvents.revision'),0);
  const calls=a.calls.length;
  stream.handlers.operation(operationTimeEvent(time));await settle();
  assert.equal(stream.closed,false);
  assert.equal(a.calls.length,calls);
 }
});

test('SSE rejects malformed or zero timestamps before accepting or deduplicating a frame',async()=>{
 for(const time of ['2026-11-11','2026-11-11T12:00:00','1900-02-29T12:00:00Z',
                    '2026-04-31T12:00:00Z','2026-11-11T24:00:00Z',
                    '2026-11-11T12:00:00+24:00','2026-11-11T12:00:00-03:60',
                    '0001-01-01T00:00:00Z','0001-01-01T01:30:00.000000000+01:30']){
  for(const replay of [false,true]){
   const {a,m}=await watchedApp(),stream=a.streams[0];
   if(replay){queueWatch(a,m);notify(stream);await settle();}
   const calls=a.calls.length;
   queueWatch(a,m);stream.handlers.operation(operationTimeEvent(time));await settle();
   assert.equal(stream.closed,true,time);
   assert.match(a.get('machine-message').textContent,/history could not be verified/);
   assert.ok(a.calls.length>calls);
   assert.equal(a.calls.at(-1).path,'/v1/projects/p1/operations/op1');
   assert.equal(a.run('operationNotification?.revision'),replay?0:undefined);
   assert.equal(a.run('operationDone'),false);
   queueWatch(a,m);a.get('refresh-machines').listeners.click();await settle();
   assert.equal(a.streams.length,2);
   assert.equal(a.streams[1].closed,false);
  }
 }
});

test('SSE reconnect refuses a replay whose numeric token rounds to the last revision',async()=>{
 for(const token of ['-0','0.0','0e0','1e-500']){
  const {a,m}=await watchedApp(),stream=a.streams[0];
  queueWatch(a,m);notify(stream,0);await settle();
  queueWatch(a,m);stream.onerror();await settle();
  const raw=String.raw`{"operation_id":"op1","type":"operation.requested","created_at":"2026-11-11T12:00:00Z","\u0072evision": ${token} }`;
  assert.equal(JSON.parse(raw).revision===0,true);
  queueWatch(a,m);
  stream.handlers.operation({data:raw,lastEventId:'v1:cDE:b3Ax:0'});
  await settle();
  assert.equal(stream.closed,true,token);
  assert.match(a.get('machine-message').textContent,/history could not be verified/);
  assert.equal(a.calls.at(-1).path,'/v1/projects/p1/operations/op1');
  assert.equal(a.run('operationDone'),false);
 }
});

test('operation notification shape check counts only unquoted separators within the payload bound',async()=>{
 const a=app();await settle();
 const parse=raw=>a.run('parseOperationNotification('+JSON.stringify(raw)+')');
 const event={operation_id:'op1',type:'operation.requested',revision:0,created_at:'2026-11-11T12:00:00Z'};
 const raw=JSON.stringify(event);
 assert.equal(parse(raw.padEnd(2048)).revision,0);
 for(const invalid of [null,'null','[]',raw.slice(0,-1),raw.padEnd(2049),JSON.stringify({...event,extra:1})])
  assert.throws(()=>parse(invalid));
 // This helper checks shape only. The watch separately checks the actual operation ID.
 for(const value of ['one:two','a"b:c','a\\":b','x\\\\:y'])
  assert.equal(parse(JSON.stringify({...event,operation_id:value})).operation_id,value);
});

test('a numbered operation reply cannot fall behind a delivered event after disconnect',async()=>{
 const {a,m}=await watchedApp(),stream=a.streams[0];
 function queue(Revision,Status){
  a.responses.push(ok({templates:[template],can_manage:true}),ok({machines:[m]}),ok({ProjectID:'p1',ID:'op1',Revision,Status}));
 }
 queue(0,'pending');notify(stream,0);await settle();
 queue(0,'pending');stream.onerror();await settle();
 queue(0,'pending');notify(stream,1);await settle();
 assert.equal(stream.closed,true);
 assert.match(a.get('machine-operation').textContent,/could not be verified/);
 queue(0,'pending');a.get('refresh-machines').listeners.click();await settle();
 assert.match(a.get('machine-operation').textContent,/could not be verified/);
 assert.equal(a.streams.length,1);
 queue(2,'succeeded');await a.run('refreshMachines()');
 assert.match(a.get('machine-operation').textContent,/op1: succeeded/);
});

test('a newer event during an in-flight status read prevents stale completion and drains the queued read',async()=>{
 const {a,m}=await watchedApp(),stream=a.streams[0];
 const row=()=>a.responses.push(ok({templates:[template],can_manage:true}),ok({machines:[m]}));
 let release;
 row();a.responses.push(new Promise(resolve=>{release=resolve;}));
 notify(stream,0);await settle();
 assert.equal(a.calls.at(-1).path,'/v1/projects/p1/operations/op1');
 notify(stream,1);notify(stream,2);
 row();a.responses.push(ok({ProjectID:'p1',ID:'op1',Status:'failed',Revision:2}));
 const count=a.calls.length;
 release(ok({ProjectID:'p1',ID:'op1',Status:'succeeded',Revision:1}));
 await settle();
 assert.equal(a.calls.length,count+3);
 assert.match(a.get('machine-operation').textContent,/op1: failed/);
 assert.equal(a.run('operationDone'),true);
 assert.equal(stream.closed,true);
});

test('fresh stream replay keeps the highest notification for this selection only',async()=>{
 const {a,m}=await watchedApp(),first=a.streams[0];
 for(const r of [0,1,2]){queueWatch(a,m);notify(first,r);await settle();}
 queueWatch(a,m);a.get('refresh-machines').listeners.click();await settle();
 assert.equal(first.closed,true);
 const second=a.streams[1];
 a.responses.push(ok({templates:[template],can_manage:true}),ok({machines:[m]}),ok({ProjectID:'p1',ID:'op1',Status:'succeeded',Revision:1}));
 notify(second,0);await settle();
 assert.equal(second.closed,true);
 assert.match(a.get('machine-operation').textContent,/could not be verified/);
 const replacement={...m,lifecycle_operation_id:'op2',generation:2};
 a.responses.push(ok({templates:[template],can_manage:true}),ok({machines:[replacement]}),ok({ProjectID:'p1',ID:'op2',Status:'pending',Revision:0}));
 await a.run('refreshMachines()');
 assert.match(a.get('machine-operation').textContent,/op2: pending/);
 assert.equal(a.streams.length,3);
});

test('deletion can empty a continuation without emptying the project or losing previous-page holds',async()=>{
 const a=await machineApp();
 const prior={...machine,desired_state:'deleted',observed_state:'stopped',runtime_current:true,checkpoint_held:true,cold_source_held:true};
 const catalog=ok({templates:[template],can_manage:true});
 a.responses.push(catalog,ok({machines:[prior],next_after:prior.id}));
 await a.run('refreshMachines()');
 let settlePage;
 a.responses.push(catalog,{status:200,ok:true,json:()=>new Promise(resolve=>settlePage=resolve)});
 const next=a.get('machine-next').listeners.click();
 await settle();
 assert.match(allText(a.get('machine-list')),/Loading/);
 assert.equal(a.calls.at(-1).path,'/v1/projects/p1/machines?view=active&limit=100&after=m1');
 settlePage({machines:[]});
 await next;
 assert.match(allText(a.get('machine-list')),/No machines on this page.*Previous page/);
 assert.equal(a.get('machine-previous').disabled,false);
 assert.equal(a.get('machine-next').disabled,true);
 a.responses.push(catalog,ok({machines:[prior]}));
 await a.get('machine-previous').listeners.click();
 assert.match(allText(a.get('machine-list')),/Observed stopped.*Runtime evidence Current.*Checkpoint reservation Held.*Cold recovery source disk Held/);
 a.get('machine-view').value='history';
 a.responses.push(catalog,ok({machines:[{...machine,id:'m2',desired_state:'deleted',observed_state:'deleted',runtime_current:true}]}));
 await a.get('machine-view').listeners.change();
 assert.equal(a.calls.at(-1).path,'/v1/projects/p1/machines?view=history&limit=100');
 assert.match(allText(a.get('machine-list')),/m2/);
 assert.doesNotMatch(allText(a.get('machine-list')),/m1|Held/);
});

test('inventory distinguishes empty views from unavailable reads and discards stale current rows',async()=>{
 const a=await machineApp();
 const catalog=ok({templates:[template],can_manage:true});
 for(const [view,label] of [['history','No deleted machines'],['active','No active or pending machines']]){
  a.get('machine-view').value=view;
  a.responses.push(catalog,ok({machines:[]}));
  await a.get('machine-view').listeners.change();
  assert.ok(allText(a.get('machine-list')).includes(label));
 }
 for(const prefix of [[],[catalog]]){
  a.responses.push(catalog,ok({machines:[{...machine,observed_state:'running',runtime_current:true}],next_after:machine.id}));
  await a.run('refreshMachines()');
  assert.match(allText(a.get('machine-list')),/Runtime evidence Current/);
  a.responses.push(...prefix,{status:503,ok:false,json:async()=>({error:'temporarily_unavailable'})});
  await a.run('refreshMachines()');
  assert.match(allText(a.get('machine-list')),/Inventory unavailable/);
  assert.doesNotMatch(allText(a.get('machine-list')),/m1|Current|No machines/);
  assert.equal(a.get('machine-next').disabled,true);
 }
});

test('operation lookup failure retains verified stale observations and reservation labels',async()=>{
 const a=await machineApp();
 const stale={...machine,observed_state:'running',runtime_current:false,checkpoint_held:true,lifecycle_operation_id:'op1'};
 a.run("operationID='op1'");
 a.responses.push(ok({templates:[template],can_manage:true}),ok({machines:[stale]}),
  {status:503,ok:false,json:async()=>({error:'temporarily_unavailable'})});
 await a.run('refreshMachines()');
 assert.match(allText(a.get('machine-list')),/Observed running.*Not current.*Checkpoint reservation Held/);
 assert.match(a.get('machine-message').textContent,/Unable to refresh/);
 assert.equal(a.get('create-machine').disabled,true);
});

test('a canceled operation after reconnect ends the watch only after the terminal GET',async()=>{
 const {a,m}=await watchedApp('pending'),stream=a.streams[0];
 function queuePending(){
  a.responses.push(ok({templates:[template],can_manage:true}),ok({machines:[m]}),ok({ProjectID:'p1',ID:'op1',Status:'pending',Revision:0}));
 }
 queuePending();notify(stream,0);await settle();
 stream.readyState=0;
 queuePending();stream.onerror();await settle();
 stream.readyState=1;
 let release;
 a.responses.push(ok({templates:[template],can_manage:true}),ok({machines:[m]}),new Promise(resolve=>{release=resolve;}));
 notify(stream,1);await settle();
 assert.equal(a.calls.at(-1).path,'/v1/projects/p1/operations/op1');
 assert.match(a.get('machine-operation').textContent,/op1: pending/);
 assert.equal(stream.closed,false);
 release(ok({ProjectID:'p1',ID:'op1',Status:'canceled',Revision:1}));
 await settle();
 assert.match(a.get('machine-operation').textContent,/op1: canceled/);
 assert.equal(a.run('operationDone'),true);
 assert.equal(stream.closed,true);
 const calls=a.calls.length;
 notify(stream,1);stream.onerror();await settle();
 assert.equal(a.calls.length,calls);
 assert.equal(a.streams.length,1);
});

test('Go operation cursor boundaries survive a reconnect at the end of retained history',async()=>{
 const vectors=JSON.parse(readFileSync(new URL('./testdata/operation_cursors.json',import.meta.url),'utf8'));
 const {a,m}=await watchedApp(),stream=a.streams[0];
 const deliver=v=>stream.handlers.operation({lastEventId:v.id,data:v.data});
 for(let r=0;r<=63;r++){
  queueWatch(a,m);
  const v=vectors.find(v=>v.id.endsWith(':'+r));
  if(v)deliver(v);else notify(stream,r);
  await settle();
 }
 assert.equal(a.run('operationEvents.revision'),63);
 queueWatch(a,m);stream.onerror();await settle();
 stream.onopen?.();
 const before=a.calls.length;
 deliver(vectors[2]);await settle();
 assert.equal(stream.closed,false);
 assert.equal(a.calls.length,before);
 queueWatch(a,m);deliver(vectors[3]);await settle();
 assert.equal(stream.closed,true);
 assert.equal(a.run('operationNotification.revision'),63);
 assert.match(a.get('machine-message').textContent,/history could not be verified/);
});

test('canonical int64 cursor examples cannot be rounded into dashboard revisions',async()=>{
 const vectors=JSON.parse(readFileSync(new URL('./testdata/operation_cursors.json',import.meta.url),'utf8'));
 const large=vectors.slice(4);
 assert.equal(JSON.parse(large[1].data).revision,JSON.parse(large[2].data).revision);
 assert.notEqual(large[1].id,large[2].id);
 for(const {data,id} of large){
  const {a,m}=await watchedApp(),stream=a.streams[0];
  // Verify token rejection independently of the stream's gap check.
  if(String(JSON.parse(data).revision)!==id.split(':').at(-1))
   assert.throws(()=>a.run('parseOperationNotification('+JSON.stringify(data)+')'));
  queueWatch(a,m);
  stream.handlers.operation({data,lastEventId:id});
  await settle();
  assert.equal(stream.closed,true,id);
  assert.equal(a.run('operationNotification'),null);
  assert.equal(a.run('operationDone'),false);
  assert.match(a.get('machine-message').textContent,/history could not be verified/);
 }
});

test('checkpoint replies select only the operation for the requested action',async()=>{
 const a=await machineApp();
 const source={project_id:'p1',machine_id:'m1',start_operation_id:'start',suspend_operation_id:'suspend'};
 const resume={identity:{operation_id:'resume'},manifest:{checkpoint_id:'cp1',source}};
 const cp={project_id:'p1',machine_id:'m1',id:'cp1',discovery:{checkpoint_id:'cp1',source},
  cleanup_command:{machine_id:'m1',operation_id:'cleanup',checkpoints:[{checkpoint_id:'other'},{checkpoint_id:'cp1'}]},
  abort_command:{operation_id:'abort',resume},resume_command:{operation_id:'resume',action:'machine.resume',machine_id:'m1',checkpoint_resume:resume}};
 const read=(action,reply)=>a.run(`checkpointAdmissionOperation({action:'${action}',target:'m1'},${JSON.stringify(reply)})`);
 for(const [action,op,field] of [['suspend','suspend','discovery'],['resume','resume','resume_command'],['checkpoint-abort','abort','abort_command'],['checkpoint-delete','cleanup','cleanup_command'],['checkpoint-suspend-abort','cancel','suspend_abort']]){
  const checkpoint=action==='checkpoint-suspend-abort'?{...cp,suspend_abort:{operation_id:'cancel'}}:cp;
  assert.equal(read(action,{checkpoint,replayed:true}),op);
  for(const reply of [{checkpoint},{checkpoint,replayed:1},{checkpoint,replayed:false,other:true},
    ...[{id:'bad/id'},{machine_id:'other'},{project_id:'other'},{[field]:null},
        {discovery:{...cp.discovery,checkpoint_id:'foreign'}},{discovery:{...cp.discovery,source:{...source,machine_id:'other'}}}]
     .map(change=>({checkpoint:{...checkpoint,...change},replayed:true}))]){
   assert.equal(read(action,reply),null,action);
  }
 }
 assert.equal(read('checkpoint-delete',{checkpoint:{...cp,cleanup_command:{...cp.cleanup_command,checkpoints:[{checkpoint_id:'other'}]}},replayed:true}),null);
 assert.equal(read('checkpoint-delete',{checkpoint:{...cp,state:'damage_fenced',cleanup_command:undefined},replayed:false}),'');
 assert.equal(read('checkpoint-abort',{checkpoint:{...cp,abort_command:{operation_id:'resume',resume}},replayed:true}),null);
 assert.equal(read('suspend',{checkpoint:cp,replayed:false}),null);
 const foreign={...resume,manifest:{checkpoint_id:'cp1',source:{...source,machine_id:'other'}}};
 assert.equal(read('resume',{checkpoint:{...cp,resume_command:{...cp.resume_command,checkpoint_resume:foreign}},replayed:true}),null);
 const fence={operation_id:'fence',machine_id:'m1',checkpoint_id:'cp1'};
 assert.equal(read('checkpoint-damage-fence',{fence,replayed:false}),'fence');
 assert.equal(read('checkpoint-damage-fence',{fence:{...fence,machine_id:'other'},replayed:true}),null);
 assert.equal(read('checkpoint-damage-fence',{checkpoint:cp,replayed:true}),null);
});

test('refused resume cancellation keeps its key and follows abort on a later cleanup replay',async()=>{
 const a=await machineApp();
 a.run("machines=[{id:'m1',desired_state:'running',observed_state:'resume_refused'}];renderMachines();window.confirm=()=>true");
 const checkpoint={id:'cp1',project_id:'p1',machine_id:'m1',discovery:{checkpoint_id:'cp1',source:{project_id:'p1',machine_id:'m1',start_operation_id:'start',suspend_operation_id:'suspend'}},
  cleanup_command:{machine_id:'m1',operation_id:'cleanup',checkpoints:[{checkpoint_id:'cp1'}]}};
 a.responses.push(ok({checkpoint,replayed:true}));
 await a.run("beginMachine('checkpoint-abort','m1')");
 const first=a.calls.at(-1);
 assert.equal(first.path,'/v1/projects/p1/machines/m1/checkpoint-abort');
 assert.match(a.get('machine-message').textContent,/Retry the same request/);
 assert.equal(a.run('operationID'),'');
 const abort_command={operation_id:'abort',resume:{identity:{operation_id:'resume'},manifest:{checkpoint_id:'cp1',source:checkpoint.discovery.source}}};
 a.responses.push(ok({checkpoint:{...checkpoint,abort_command},replayed:true}),ok({templates:[template],can_manage:true}),ok({machines:[]}),ok({ProjectID:'p1',ID:'abort',Status:'succeeded'}));
 await a.get('retry-machine').listeners.click();
 assert.equal(a.calls.at(-4).options.body,first.options.body);
 assert.equal(a.calls.at(-1).path,'/v1/projects/p1/operations/abort');
 assert.equal(a.run('machineRequest'),null);
});

test('current stopped evidence keeps holds and stop visible but retires Android actions',async()=>{
 const a=await machineApp();
 a.run('fileStreamEnabled=true;window.AgentsAndroidUI=class{dispose(){this.disposed=true}}');
 const refresh=async (row,enabled=true)=>{
  a.responses.push(ok({templates:[{...template,android_actions:enabled}],can_manage:true}),ok({machines:[row]}));
  await a.run('refreshMachines()');
  return a.get('machine-list').children[0];
 };
 const button=row=>row.children.find(b=>b.textContent==='Android applications');
 const running={...machine,observed_state:'running',runtime_current:true};
 const launch=button(await refresh(running));
 launch.onclick();
 const panel=a.run('androidPanel');
 assert.ok(panel);
 const stopped=await refresh({...machine,runtime_current:true,runtime_stopped_at:'2026-11-11T10:00:00Z',checkpoint_held:true});
 assert.equal(panel.disposed,true);
 assert.equal(button(stopped),undefined);
 assert.match(allText(stopped),/Observed stopped.*Runtime evidence Current.*Checkpoint reservation Held/);
 assert.equal(stopped.children.find(b=>b.textContent==='Stop machine').disabled,false);
 launch.onclick();
 assert.equal(a.run('androidPanel'),null);
 const stale=await refresh({...running,runtime_current:'false'});
 assert.match(allText(stale),/Not current/);
 assert.equal(button(stale),undefined);
 button(await refresh(running)).onclick();
 const reopened=a.run('androidPanel');
 assert.equal(button(await refresh(running,false)),undefined);
 assert.equal(reopened.disposed,true);
});

test('null and conflicting operation fields cannot finish a legacy watch',async()=>{
 for(const bad of [{Revision:null},{revision:null},{Revision:null,revision:1},{Revision:1,revision:1},{status:'failed'},{id:'other'},{project_id:'other'}]){
  const {a,m}=await watchedApp();
  a.responses.push(ok({templates:[template],can_manage:true}),ok({machines:[m]}),
   ok({ProjectID:'p1',ID:'op1',Status:'succeeded',ObservedState:{marker:'unverified'},...bad}));
  notify(a.streams[0]);
  await settle();
  assert.equal(a.run('operationDone'),false);
  assert.match(a.get('machine-operation').textContent,/could not be verified/);
  assert.doesNotMatch(a.get('machine-operation').textContent,/succeeded|unverified/);
 }
});
