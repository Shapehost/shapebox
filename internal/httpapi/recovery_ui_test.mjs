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
function app(withEvents=false){
 const elements=new Map(),calls=[],responses=[],streams=[],timers=[];let now=0;class ClockDate extends Date{static now(){return now;}}
 class FakeEventSource{constructor(url){this.url=url;this.handlers={};this.readyState=1;this.closed=false;streams.push(this);}addEventListener(name,fn){this.handlers[name]=fn;}close(){this.closed=true;this.readyState=2;}}
 const get=id=>{if(!elements.has(id))elements.set(id,new Element());return elements.get(id);};
 const context=vm.createContext({AbortController,Date:ClockDate,btoa:value=>Buffer.from(value).toString('base64'),...(withEvents?{EventSource:FakeEventSource}:{}),document:{getElementById:get,createElement:()=>new Element()},location:{pathname:'/login',assign(){}},history:{replaceState(){}},window:{addEventListener(){},confirm:()=>true},setTimeout:(fn,ms)=>{timers.push({fn,ms,due:now+ms,active:true});return timers.length;},clearTimeout(id){if(timers[id-1])timers[id-1].active=false;},crypto:{randomUUID:()=> 'stable-key'},fetch:async(path,options)=>{calls.push({path,options});return responses.shift()||{status:401,ok:false,json:async()=>({error:'unauthorized'})};}});
 vm.runInContext(source,context);
 return {get,calls,responses,streams,timers,setClock:value=>{now=value;},run:code=>vm.runInContext(code,context)};
}
const settle=()=>new Promise(resolve=>setImmediate(resolve));
test('recovery shows current holds and released source semantics with literal hostile labels',async()=>{
 const a=app();await settle();a.run("projectID='project';canManage=true;recoveryData={snapshots:[],restores:[],publications:[{publication:{id:'<img>',state:'released'},storage_label:'Local storage',remote_reserved_mib:42,staging_reserved_mib:0,source_reference_held:false,restore_references:1,actions:{restore:{eligible:true,reason:'Admission rechecks'},cancel:{eligible:false,reason:'Already verified'}}}]};renderRecovery()");
 const row=a.get('recovery-list').children[0];assert.equal(row.children[0].textContent,'Publication <img>');const fields=row.children[1].children.map(v=>v.textContent).join('|');assert.match(fields,/Verified; source export released/);assert.match(fields,/42 MiB/);assert.match(fields,/Not qualified/);assert.equal(row.children[4].disabled,true);
});
test('lost mutation reply preserves exact key and auth loss clears recovery',async()=>{
 const a=app();await settle();a.run("projectID='project';canManage=true");a.responses.push({status:503,ok:false,json:async()=>({error:'unavailable'})});await a.run("beginRecovery('restore','/v1/projects/project/snapshots/s/restore',{eligible:true})");const first=a.calls.at(-1);assert.equal(a.get('retry-recovery').hidden,false);assert.equal(a.get('project-select').disabled,true);
 a.responses.push({status:503,ok:false,json:async()=>({error:'unavailable'})});await a.run('sendRecovery()');assert.equal(a.calls.at(-1).options.body,first.options.body);assert.equal(a.calls.at(-1).path,first.path);
 a.responses.push({status:403,ok:false,json:async()=>({error:'unauthorized'})});await a.run('refreshRecovery()');assert.equal(a.get('recovery-area').hidden,true);assert.equal(a.get('recovery-list').children.length,0);assert.equal(a.run('recoveryRequest'),null);
});
test('late recovery data cannot repopulate a changed project',async()=>{
 const a=app();await settle();a.run("projectID='old';canManage=true");let release;const pending=new Promise(resolve=>release=resolve);a.responses.push({status:200,ok:true,json:()=>pending});const request=a.run('refreshRecovery()');await settle();a.run("clearMachines();projectID='new'");release({publications:[{publication:{id:'old-data'}}]});await request;assert.equal(a.get('recovery-list').children.length,0);
});
const linuxFork={version:1,copied:['application_data','app_credentials_and_tokens'],reset:['os_machine_id','ssh_host_keys'],summary:'Forking this Linux machine copies its root and data disks byte for byte; <b>credentials</b> are copied.'};
const androidFork={version:1,copied:['android_device_identifiers'],reset:['hostname'],summary:'Forking this Android machine copies Android identifiers.'};
const field=(row,name)=>{const dl=row.children[1].children;const i=dl.findIndex(v=>v.textContent===name);return i<0?undefined:dl[i+1].textContent;};
test('recovery rows show the fork disclosure of each template, with a fixed fallback',async()=>{
 const a=app();await settle();
 a.run("projectID='project';canManage=true;templates="+JSON.stringify([{id:'linux',spec:{},fork_disclosure:linuxFork},{id:'android-old',spec:{},android:{fork_disclosure:androidFork}},{id:'android-new',spec:{},fork_disclosure:androidFork,android:{fork_disclosure:{version:1,summary:'nested ignored'}}},{id:'future',spec:{},fork_disclosure:{version:2,summary:'future'}},{id:'blank',spec:{},fork_disclosure:{version:1,summary:'  '}}])+";recoveryData="+JSON.stringify({restores:[],snapshots:[{snapshot:{id:'s-linux',state:'ready',template_id:'linux'}},{snapshot:{id:'s-old',state:'ready',template_id:'android-old'}},{snapshot:{id:'s-new',state:'ready',template_id:'android-new'}},{snapshot:{id:'s-gone',state:'ready',template_id:'gone'}},{snapshot:{id:'s-future',state:'ready',template_id:'future'}},{snapshot:{id:'s-blank',state:'ready',template_id:'blank'}}],publications:[{publication:{id:'p-linux',state:'verified',snapshot_id:'s-linux'}},{publication:{id:'p-orphan',state:'verified',snapshot_id:'deleted'}}]})+";renderRecovery()");
 const rows=a.get('recovery-list').children,fallback=a.run('forkFallback');
 assert.match(fallback,/application data and credentials/);assert.match(fallback,/byte for byte/);
 for(const phrase of ['same project','Android forks','device identifiers','ADB keys','Only platform identity','SSH host keys','Memory and running processes'])assert.ok(fallback.includes(phrase),phrase);
 assert.deepEqual(rows.map(r=>[r.children[0].textContent,field(r,'Fork disclosure')]),[
  ['Snapshot s-linux',linuxFork.summary],['Snapshot s-old',androidFork.summary],['Snapshot s-new',androidFork.summary],['Snapshot s-gone',fallback],['Snapshot s-future',fallback],['Snapshot s-blank',fallback],
  ['Publication p-linux',linuxFork.summary],['Publication p-orphan',fallback]]);
 assert.equal(rows.some(r=>field(r,'Android fork disclosure')!==undefined),false);
});
test('an unusable template summary preserves the older Android disclosure',async()=>{
 const a=app();await settle();
 for(const summary of ['   ','\u200b\u001b',42]){
  a.run('templates='+JSON.stringify([{id:'android',fork_disclosure:{version:1,summary},android:{fork_disclosure:androidFork}}]));
  assert.equal(a.run("templateFork('android')"),androidFork.summary);
  assert.equal(a.run('forkDisclosureText(templates[0].fork_disclosure)'),a.run('forkFallback'));
 }
});
test('restore answers show the returned fork disclosure; other recovery actions do not',async()=>{
 const refresh=()=>({status:200,ok:true,json:async()=>({project_id:'project',snapshots:[],publications:[],restores:[]})});
 const reply=body=>({status:202,ok:true,json:async()=>body});
 const restore=async(a,path,body)=>{a.responses.push(reply({...body,machine:{...body.machine,project_id:'project',operation_id:'fork',current_operation_id:'fork'}}),refresh());await a.run("beginRecovery('restore','"+path+"',{eligible:true})");return a.get('recovery-message').textContent;};
 const a=app();await settle();a.run("projectID='project';canManage=true");const fallback=a.run('forkDisclosureText(undefined)');
 let m=await restore(a,'/v1/projects/project/snapshots/s/restore',{machine:{id:'m1'},fork_disclosure:linuxFork});
 assert.ok(m.startsWith('Fork disclosure: '+linuxFork.summary+' Request accepted'),m);
 m=await restore(a,'/v1/projects/project/publications/p/restore',{machine:{id:'m2'},fork_disclosure:androidFork});
 assert.ok(m.startsWith('Fork disclosure: '+androidFork.summary+' Request accepted'),m);
 m=await restore(a,'/v1/projects/project/snapshots/s/restore',{machine:{id:'m3'}});
 assert.ok(m.startsWith('Fork disclosure: '+fallback+' Request accepted'),m);
 m=await restore(a,'/v1/projects/project/snapshots/s/restore',{machine:{id:'m4'},fork_disclosure:{version:1,summary:7}});
 assert.ok(m.startsWith('Fork disclosure: '+fallback+' Request accepted'),m);
 a.responses.push(reply({publication:{id:'p',snapshot_id:'s',project_id:'project',operation_id:'publish'}}),refresh());
 await a.run("beginRecovery('publish','/v1/projects/project/snapshots/s/publications',{eligible:true})");
 assert.match(a.get('recovery-message').textContent,/Request accepted/);
 assert.doesNotMatch(a.get('recovery-message').textContent,/Fork disclosure/);
});
for(const source of ['snapshots','publications'])test(source+' explain the immutable initramfs prerequisite only for that admission refusal',async()=>{
 for(const reason of ['snapshot_initramfs_required',undefined]){
  const a=app();await settle();a.run("projectID='project';canManage=true");
  a.responses.push({status:409,ok:false,json:async()=>({error:'no_capacity',reason})},
                   {status:200,ok:true,json:async()=>({snapshots:[],restores:[],publications:[]})});
  await a.run("beginRecovery('restore','/v1/projects/project/"+source+"/s/restore',{eligible:true})");
  const message=a.get('recovery-message').textContent;
  if(reason)assert.match(message,/pinned immutable initramfs/);
  else {assert.match(message,/no_capacity/);assert.doesNotMatch(message,/initramfs/);}
  assert.equal(a.run('recoveryRequest'),null);
 }
});
test('recovery withholds mixed project rows and invalid restore identities',async()=>{
 const a=app();await settle();a.run("projectID='project';canManage=true");
 const empty={project_id:'project',snapshots:[],publications:[],restores:[]};
 for(const changes of [{project_id:'foreign'},{snapshots:[{snapshot:{id:'s',project_id:'foreign'}}]},{publications:[{publication:{id:'p',project_id:'foreign'}}]},{restores:[{machine_id:'m',operation_id:'../other',publication_id:'p'}]}]){
  a.responses.push({status:200,ok:true,json:async()=>({...empty,...changes})});
  await a.run('refreshRecovery()');
  assert.equal(a.run('recoveryData'),null);
  assert.equal(a.get('recovery-list').children.length,0);
  assert.match(a.get('recovery-message').textContent,/invalid project recovery view/);
 }
});
test('recovery verifies admitted operation before displaying a reply and retains retry identity',async()=>{
 const fork={machine:{id:'m',project_id:'project',operation_id:'op',current_operation_id:'op'}};
 const publication={publication:{id:'p',project_id:'project',snapshot_id:'s',operation_id:'op'}};
 const cancel={publication:{id:'p',project_id:'project',operation_id:'original',cancel_operation_id:'cancel'}};
 const tombstone={tombstone:{publication_id:'p',project_id:'project',operation_id:'a'.repeat(32)}};
 const undo={tombstone:{...tombstone.tombstone,revoke_operation_id:'undo'}};
 const abort={abort:{command:{machine_id:'m',restore_project_id:'project',operation_id:'restore'},abort:{abort_operation_id:'abort',spec:{restore:{operation_id:'restore',project_id:'project',identity:{machine_id:'m'}}}}}};
 const deletion={operation:{action:'delete',snapshot_id:'s',operation_id:'op',command:{project_id:'project',action:'delete',snapshot_id:'s',operation_id:'op'}}};
 for(const [action,path,good,bad] of [
  ['abort','machines/m/publication-restore-abort',abort,{abort:{...abort.abort,command:{...abort.abort.command,machine_id:'foreign'}}}],
  ['cancel','publications/p/cancel',cancel,{publication:{...cancel.publication,cancel_operation_id:'original'}}],
  ['delete','publications/p/delete',tombstone,{tombstone:{...tombstone.tombstone,project_id:'foreign'}}],
  ['delete-revoke','publications/p/delete-revoke',undo,tombstone],
  ['restore','snapshots/s/restore',fork,{machine:{...fork.machine,project_id:'foreign'}}],
  ['restore','publications/p/restore',fork,{machine:{...fork.machine,current_operation_id:'foreign'}}],
  ['publish','snapshots/s/publications',publication,{publication:{...publication.publication,snapshot_id:'foreign'}}],
  ['delete','snapshots/s/delete',deletion,{operation:{...deletion.operation,command:{...deletion.operation.command,operation_id:'foreign'}}}]
 ]){
  const a=app();await settle();a.run("projectID='project';canManage=true");
  const reply=body=>({status:202,ok:true,json:async()=>body});
  a.responses.push(reply(bad));
  await a.run("beginRecovery('"+action+"','/v1/projects/project/"+path+"',{eligible:true},'a'.repeat(32))");
  const first=a.calls.at(-1);
  assert.equal(a.get('retry-recovery').hidden,false);
  assert.doesNotMatch(a.get('recovery-message').textContent,/accepted|foreign/);
  a.responses.push({status:429,ok:false,json:async()=>({error:'try_later'})});
  await a.run('sendRecovery()');
  assert.equal(a.get('retry-recovery').hidden,false);
  a.responses.push(reply({...good,replayed:true}),reply({project_id:'project',snapshots:[],publications:[],restores:[]}));
  await a.run('sendRecovery()');
  assert.equal(a.calls.at(-2).path,first.path);
  assert.equal(a.calls.at(-2).options.body,first.options.body);
  assert.match(a.get('recovery-message').textContent,/Request accepted/);
  assert.equal(a.run('recoveryRequest'),null);
 }
});

test('machine polling drops manager recovery data and late replies across viewer demotion',async()=>{
 for(const late of ['read','mutation','retry']){
  const a=app();await settle();
  const ok=value=>({status:200,ok:true,json:async()=>value});
  const data={project_id:'project',snapshots:[{snapshot:{id:'s',project_id:'project'}}],publications:[],restores:[]};
  const poll=async manage=>{
   a.responses.push(ok({can_manage:manage,templates:[]}),ok({machines:[]}));
   await a.run('refreshMachines()');
  };
  a.run("projectID='project';canManage=true");
  a.responses.push(ok(data));
  await a.run('refreshRecovery()');
  assert.equal(a.get('recovery-list').children.length,1);
  let release;
  const pending=new Promise(resolve=>release=resolve);
  const publish="beginRecovery('publish','/v1/projects/project/snapshots/s/publications',{eligible:true})";
  if(late==='retry')a.responses.push({status:503,ok:false,json:async()=>({error:'unavailable'})});
  else a.responses.push({status:late==='read'?200:202,ok:true,json:()=>pending});
  const request=a.run(late==='read'?'refreshRecovery()':publish);
  await settle();
  if(late==='retry')assert.equal(a.get('retry-recovery').hidden,false);
  await poll(false);
  assert.equal(a.run('canManage'),false);
  assert.equal(a.get('recovery-area').hidden,true);
  assert.equal(a.get('recovery-list').children.length,0);
  assert.equal(a.get('recovery-message').textContent,'');
  assert.equal(a.get('retry-recovery').hidden,true);
  assert.equal(a.get('project-select').disabled,false);
  assert.equal(a.run('recoveryRequest'),null);
  await poll(true);
  assert.equal(a.get('recovery-area').hidden,false);
  assert.equal(a.get('refresh-recovery').disabled,false);
  const calls=a.calls.length;
  release(late==='read'?data:{publication:{id:'pub',project_id:'project',snapshot_id:'s',operation_id:'publish'}});
  await request;
  assert.equal(a.calls.length,calls);
  assert.equal(a.run('recoveryData'),null);
  assert.equal(a.get('recovery-list').children.length,0);
  assert.equal(a.get('recovery-message').textContent,'');
  a.responses.push(ok(data));
  await a.run('refreshRecovery()');
  assert.equal(a.get('recovery-list').children.length,1);
 }
});

test('cold recovery tracks the requested operation and preserves the key on incomplete replies',async()=>{
 const ok=body=>({status:200,ok:true,json:async()=>body});
 for(const [action,field] of [
  ['checkpoint-cold-recover',''],
  ['checkpoint-cold-dispose','disposal_command'],
  ['checkpoint-cold-recover-uncertain','launch_recovery_command'],
  ['checkpoint-cold-recover-contained','contained_recovery_command']
 ]){
  const a=app();await settle();
  const machine=field?{id:'m',cold_pending:true,desired_state:'running',observed_state:'pending'}:
   {id:'m',desired_state:'suspended',observed_state:'resume_refused'};
  a.run("projectID='project';canManage=true;machines="+JSON.stringify([machine]));
  const cold={identity:{operation_id:'boot'}};
  const recovery={project_id:'project',machine_id:'m',checkpoint_id:'cp',operation_id:'boot',
   command:{machine_id:'m',action:'machine.checkpoint.cold-recover',operation_id:'boot',checkpoint_cold_recovery:cold}};
  const good=field?{...recovery,[field]:{operation_id:'cleanup',cold}}:recovery;
  const op=field?'cleanup':'boot';
  const invalid=[{}, {cold_recovery:{...good,project_id:'foreign'}},{cold_recovery:{...good,machine_id:'other'}},
   {cold_recovery:{...good,command:{...good.command,operation_id:'other'}}},
   {cold_recovery:good,machine:{id:'other'}}];
  if(field)invalid.push({cold_recovery:recovery},{cold_recovery:{...good,[field]:{operation_id:'boot',cold}}},
   {cold_recovery:{...good,[field]:{operation_id:'cleanup',cold:{identity:{operation_id:'other'}}}}});
  let first;
  for(const reply of invalid){
   a.responses.push(ok(reply));
   await a.run(first?'sendMachine()':"beginMachine('"+action+"','m')");
   first??=a.calls.at(-1);
   assert.equal(a.calls.at(-1).path,first.path);
   assert.equal(a.calls.at(-1).options.body,first.options.body);
   assert.equal(a.get('retry-machine').hidden,false,action);
   assert.doesNotMatch(a.get('machine-operation').textContent,/accepted|foreign|other/);
  }
  // The machine may no longer be on the active page after admission.
  a.responses.push(ok({cold_recovery:good,replayed:true}),ok({can_manage:true,templates:[]}),ok({machines:[]}),
   {status:503,ok:false,json:async()=>({error:'unavailable'})});
  await a.run('sendMachine()');
  assert.equal(a.calls.at(-4).options.body,first.options.body);
  assert.equal(a.calls.at(-1).path,'/v1/projects/project/operations/'+op);
  assert.equal(a.run('selectedMachineID'),'m');
  assert.equal(a.run('machineRequest'),null);
  assert.match(a.get('machine-operation').textContent,/status has not been confirmed/);
  assert.doesNotMatch(a.get('machine-operation').textContent,/pending|succeeded/);
  a.responses.push(ok({can_manage:true,templates:[]}),ok({machines:[]}),ok({ID:op,ProjectID:'project',Status:'running'}));
  await a.run('refreshMachines()');
  assert.match(a.get('machine-operation').textContent,new RegExp(op+': running'));
 }
});

test('recovery shows only the current cancellation refusal and clears it after drain',async()=>{
 const a=app();await settle();
 const pub={id:'1'.repeat(32),node_id:'node',cancel_operation_id:'2'.repeat(32),state:'canceling'};
 const refusal={publication_id:pub.id,node_id:pub.node_id,cancel_operation_id:pub.cancel_operation_id,reason:'node_journal_full',journal_records:1024,refusals:3,first_refused_at:'2026-12-01T10:00:00Z',last_refused_at:'2026-12-01T10:04:00Z',details:'private debug text'};
 function render(refusal){
  const view={publications:[{publication:{...pub,cancellation_refusal:refusal},remote_reserved_mib:42}]};
  a.run("projectID='project';canManage=true;recoveryData="+JSON.stringify(view)+";renderRecovery()");
  return a.get('recovery-list').children[0];
 }
 const blocked=render(refusal);
 assert.equal(field(blocked,'Cancellation refusal'),'node_journal_full');
 assert.equal(field(blocked,'Journal records'),'1024');
 assert.equal(field(blocked,'Refusals'),'3');
 assert.equal(field(blocked,'First refusal'),new Date(refusal.first_refused_at).toLocaleString());
 assert.equal(field(blocked,'Last refusal'),new Date(refusal.last_refused_at).toLocaleString());
 assert.match(field(blocked,'Cancellation status'),/journal is full/);
 assert.ok(blocked.children[1].children.every(c=>!c.textContent.includes('private debug text')));
 const hostile=render({...refusal,reason:'<img>'});
 assert.equal(field(hostile,'Cancellation refusal'),'<img>');
 assert.doesNotMatch(field(hostile,'Cancellation status'),/journal is full/);
 for(const key of ['publication_id','node_id','cancel_operation_id']){
  assert.equal(field(render({...refusal,[key]:'other'}),'Cancellation refusal'),undefined);
 }
 const drained=render();
 assert.equal(field(drained,'Cancellation refusal'),undefined);
 assert.equal(field(drained,'Last refusal'),undefined);
 assert.match(field(drained,'Cancellation status'),/Waiting for the node/);
 assert.equal(field(drained,'Current remote reservation'),'42 MiB');
 pub.state='canceled_dispatched';
 const released=render(refusal);
 assert.equal(field(released,'Cancellation refusal'),undefined);
 assert.equal(field(released,'Cancellation status'),undefined);
 assert.equal(field(released,'Current remote reservation'),'42 MiB');
});

test('cancel uses refreshed publication holds for cleanup guidance',async()=>{
 const a=app();await settle();
 const project='1'.repeat(32),id='2'.repeat(32);
 const pub={id,project_id:project,snapshot_id:'3'.repeat(32),operation_id:'4'.repeat(32),state:'pending'};
 const view=item=>({project_id:project,snapshots:[],restores:[],publications:[item]});
 const pending=view({publication:pub,actions:{cancel:{eligible:true}},remote_reserved_mib:42,staging_reserved_mib:40,source_reference_held:true});
 a.run("projectID='"+project+"';canManage=true;recoveryData="+JSON.stringify(pending)+";renderRecovery()");
 const row=()=>a.get('recovery-list').children[0];
 const accepted={...pub,state:'canceling',cancel_operation_id:'5'.repeat(32)};
 const stopped={...accepted,state:'canceled_dispatched'};
 const observed=(retention,remote,action)=>({status:200,ok:true,json:async()=>view({
  publication:stopped,retention,remote_reserved_mib:remote,staging_reserved_mib:0,source_reference_held:false,actions:{delete:action}
 })});
 a.responses.push({status:202,ok:true,json:async()=>({publication:accepted})},observed('',42,{eligible:true}));
 await row().children.find(c=>c.textContent==='Cancel').listeners.click();
 assert.equal(a.calls.at(-2).options.method,'POST');
 assert.equal(a.calls.at(-2).path,'/v1/projects/'+project+'/publications/'+id+'/cancel');
 assert.equal(a.calls.at(-1).path,'/v1/projects/'+project+'/snapshot-recovery?restore_page=1');
 assert.match(a.get('recovery-message').textContent,/Request accepted/);
 assert.doesNotMatch(a.get('recovery-message').textContent,/canceling/);
 assert.equal(field(row(),'State'),'canceled_dispatched');
 assert.equal(field(row(),'Current remote reservation'),'42 MiB');
 assert.match(field(row(),'Next step'),/choose Delete on this publication/);
 for(const [retention,remote,action,expected] of [
  ['',42,{eligible:false,reason:'Reboot recovery fence'},/Reboot recovery fence/],
  ['tombstoned',42,{eligible:false},/after collection/],
  ['collecting',42,{eligible:false},/after collection/],
  ['collected',0,{eligible:false},null],
  ['',0,{eligible:false},null]
 ]){
  a.responses.push(observed(retention,remote,action));
  await a.run('refreshRecovery()');
  const step=field(row(),'Next step');
  if(expected)assert.match(step,expected);
  else assert.equal(step,undefined);
 }
});

test('publication delete and undo follow refreshed retention and keep the reviewed deletion on retry',async()=>{
 const project='1'.repeat(32),id='2'.repeat(32),original='3'.repeat(32),replacement='4'.repeat(32);
 const pub={id,project_id:project,state:'released'};
 const deletion={project_id:project,publication_id:id,operation_id:original};
 const revoked={...deletion,revoke_operation_id:'5'.repeat(32)};
 const reply=(value,status=200)=>({status,ok:status<400,json:async()=>value});
 const observed=(retention,operation,undo={eligible:retention==='tombstoned'})=>reply({
  project_id:project,snapshots:[],restores:[],publications:[{
   publication:pub,remote_reserved_mib:42,retention,tombstone_operation_id:operation,
   actions:{delete:{eligible:!retention},'delete-revoke':undo}
  }]
 });
 for(const outcome of ['retained','conflict','replacement']){
  const a=app();await settle();
  const row=()=>a.get('recovery-list').children[0];
  const button=label=>row().children.find(c=>c.textContent===label);
  a.run("projectID='"+project+"';canManage=true");
  a.responses.push(observed(''),reply({tombstone:deletion},202),observed('tombstoned',original));
  await a.run('refreshRecovery()');
  await button('Delete').listeners.click();
  const post=a.calls.at(-2);
  assert.equal(post.path,'/v1/projects/'+project+'/publications/'+id+'/delete');
  assert.deepEqual(JSON.parse(post.options.body),{key:'stable-key'});
  assert.match(field(row(),'Next step'),/Undo delete before collection/);
  assert.equal(button('Undo delete').disabled,false);
  assert.doesNotMatch(a.get('recovery-message').textContent,/operation_id/);
  if(outcome==='conflict'){
   a.responses.push(reply({error:'conflict'},409),observed('collecting',original));
  }else if(outcome==='replacement'){
   a.responses.push(reply({tombstone:{...revoked,operation_id:replacement}},202));
  }else{
   a.responses.push(reply({tombstone:revoked},202),observed(''));
  }
  const index=a.calls.length;
  await button('Undo delete').listeners.click();
  const undo=a.calls[index];
  assert.equal(undo.path,post.path+'-revoke');
  assert.deepEqual(JSON.parse(undo.options.body),{key:'stable-key',tombstone_operation_id:original});
  if(outcome==='replacement'){
   assert.equal(a.get('retry-recovery').hidden,false);
   assert.doesNotMatch(a.get('recovery-message').textContent,/accepted/);
   a.responses.push(observed('tombstoned',replacement),reply({tombstone:revoked,replayed:true},202),observed('tombstoned',replacement));
   await a.run('refreshRecovery()');
   await a.get('retry-recovery').listeners.click();
   assert.equal(a.calls.at(-2).options.body,undo.options.body);
   assert.equal(field(row(),'Retention'),'tombstoned');
   assert.match(field(row(),'Next step'),/Undo delete before collection/);
   assert.equal(button('Undo delete').disabled,false);
   assert.doesNotMatch(a.get('recovery-message').textContent,/revoke_operation_id/);
  }else if(outcome==='conflict'){
   assert.match(a.get('recovery-message').textContent,/Request rejected/);
   assert.match(field(row(),'Next step'),/no longer be undone/);
   assert.equal(button('Undo delete').disabled,true);
  }else{
   assert.equal(field(row(),'Retention'),'Retained');
   assert.equal(field(row(),'Next step'),undefined);
   assert.equal(button('Undo delete').disabled,true);
   assert.equal(button('Delete').disabled,false);
  }
  assert.equal(a.get('retry-recovery').hidden,true);
  assert.equal(field(row(),'Current remote reservation'),'42 MiB');
 }
});

test('undo requires an identified live deletion and respects the recovery fence',async()=>{
 const a=app();await settle();
 a.run("projectID='project';canManage=true");
 for(const [retention,operation,eligible] of [
  ['tombstoned',undefined,true],['tombstoned','A'.repeat(32),true],['tombstoned','1'.repeat(31),true],
  ['tombstoned','2'.repeat(32),false],['collecting','3'.repeat(32),true]
 ]){
  const item={publication:{id:'1'.repeat(32),state:'released'},retention,tombstone_operation_id:operation,
   actions:{'delete-revoke':{eligible,reason:'Reboot recovery fence'}}};
  a.run('recoveryData='+JSON.stringify({publications:[item]})+';renderRecovery()');
  const row=a.get('recovery-list').children[0];
  const undo=row.children.find(c=>c.textContent==='Undo delete');
  assert.equal(undo.disabled,true);
  if(!eligible)assert.match(field(row,'Next step'),/Reboot recovery fence/);
  const calls=a.calls.length;
  await undo.listeners.click();
  assert.equal(a.calls.length,calls);
 }
});

test('a successful manual refresh clears a read error but keeps the unconfirmed cancellation key',async()=>{
 const a=app();await settle();
 const project='1'.repeat(32),id='2'.repeat(32),path='/v1/projects/'+project+'/publications/'+id+'/cancel';
 const unavailable={status:503,ok:false,json:async()=>({error:'temporarily_unavailable'})};
 const view={project_id:project,snapshots:[],restores:[],publications:[{publication:{id,project_id:project,state:'canceling'}}]};
 a.responses.push(unavailable,unavailable,{status:200,ok:true,json:async()=>view},unavailable);
 a.run("projectID='"+project+"';canManage=true");
 await a.run("beginRecovery('cancel','"+path+"',{eligible:true})");
 const first=a.calls.at(-1);
 await a.run('refreshRecovery()');
 assert.match(a.get('recovery-message').textContent,/Recovery state unavailable/);
 await a.run('refreshRecovery()');
 const notice=a.get('recovery-message').textContent;
 assert.doesNotMatch(notice,/unavailable/);
 assert.match(notice,/Retry preserves/);
 assert.equal(a.get('recovery-list').children.length,1);
 assert.equal(a.get('retry-recovery').hidden,false);
 await a.get('retry-recovery').listeners.click();
 assert.equal(a.calls.at(-1).path,path);
 assert.equal(a.calls.at(-1).options.body,first.options.body);
});

test('recovery distinguishes counted failures, terminal import cleanup and publication retention',async()=>{
 const a=app();await settle();
 const view={project_id:'project',snapshots:[],publications:[
  {publication:{id:'a'.repeat(32),project_id:'project',state:'released'}},
  {publication:{id:'b'.repeat(32),project_id:'project',state:'released'},retention:'collecting',remote_reserved_mib:17},
  {publication:{id:'c'.repeat(32),project_id:'project',state:'released'},retention:'collected',remote_reserved_mib:0},
 ],restores:[
  {machine_id:'1'.repeat(32),operation_id:'5'.repeat(32),publication_id:'a'.repeat(32),state:'pending'},
  {machine_id:'2'.repeat(32),operation_id:'6'.repeat(32),publication_id:'a'.repeat(32),state:'pending',failure:{last_class:'timeout',terminal_failures:2,terminal:false,details:'private debug text'}},
  {machine_id:'3'.repeat(32),operation_id:'7'.repeat(32),publication_id:'a'.repeat(32),state:'failed_releasing',staging_reserved_mib:40,reference_held:true,failure:{last_class:'store_missing',terminal_failures:5,terminal_class:'store_missing',terminal:true}},
  {machine_id:'4'.repeat(32),operation_id:'8'.repeat(32),publication_id:'a'.repeat(32),state:'failed',staging_reserved_mib:0,reference_held:false,failure:{last_class:'integrity_mismatch',terminal_failures:5,terminal_class:'integrity_mismatch',terminal:true}}
 ]};
 a.run("projectID='project';canManage=true");
 a.responses.push({status:200,ok:true,json:async()=>view});
 await a.run('refreshRecovery()');
 const [retained,collecting,collected,fresh,retry,draining,done]=a.get('recovery-list').children;
 assert.deepEqual([retained,collecting,collected].map(r=>field(r,'Retention')),['Retained','collecting','collected']);
 assert.equal(field(collecting,'Current remote reservation'),'17 MiB');
 assert.equal(field(fresh,'Last import failure'),undefined);
 assert.equal(field(retry,'Last import failure'),'timeout');
 assert.equal(field(retry,'Failures counted toward automatic abort'),'2');
 assert.equal(field(retry,'Terminal failure'),undefined);
 assert.ok(retry.children[1].children.every(c=>!c.textContent.includes('private debug text')));
 assert.deepEqual([draining,done].map(r=>[field(r,'State'),field(r,'Terminal failure'),field(r,'Current staging reservation'),field(r,'Reference held')]),[
  ['failed_releasing','store_missing','40 MiB','Yes'],['failed','integrity_mismatch','0 MiB','No']
 ]);
});

test('recovery holds actions until the post-admission read finishes',async()=>{
 for(const outcome of ['updated','unavailable','project-changed','rejected']){
  const a=app();await settle();
  const data={project_id:'project',snapshots:[{snapshot:{id:'s',project_id:'project'},actions:{publish:{eligible:true}}}],publications:[],restores:[]};
  a.run("projectID='project';canManage=true;recoveryData="+JSON.stringify(data)+";renderRecovery()");
  const publish=()=>a.get('recovery-list').children[0].children.find(v=>v.textContent==='Publish');
  assert.equal(publish().disabled,false);
  let release;
  const pending=new Promise(resolve=>release=resolve);
  const notice=outcome==='rejected'?/Request rejected/:/Request accepted/;
  const reply=outcome==='rejected'?{status:409,ok:false,json:async()=>({error:'conflict'})}:
   {status:202,ok:true,json:async()=>({publication:{id:'p',project_id:'project',snapshot_id:'s',operation_id:'op'}})};
  a.responses.push(reply,{status:outcome==='unavailable'?503:200,ok:outcome!=='unavailable',json:()=>pending});
  const first=publish().listeners.click();await settle();
  assert.match(a.get('recovery-message').textContent,notice);
  assert.equal(publish().disabled,true);
  assert.equal(a.get('refresh-recovery').disabled,true);
  const calls=a.calls.length;
  await publish().listeners.click();
  assert.equal(a.calls.length,calls);
  if(outcome==='project-changed')a.run("clearMachines();projectID='other'");
  release(outcome==='unavailable'?{error:'temporarily_unavailable'}:{...data,snapshots:[]});
  await first;
  assert.equal(a.get('refresh-recovery').disabled,false);
  assert.equal(a.get('project-select').disabled,false);
  assert.equal(a.run('recoveryBusy'),false);
  if(outcome==='project-changed')assert.equal(a.get('recovery-message').textContent,'');
  else{
   assert.match(a.get('recovery-message').textContent,notice);
   assert.match(a.get('recovery-message').textContent,outcome==='unavailable'?/Recovery state unavailable/:/Observed/);
  }
 }
});

test('older recovery refresh cannot overwrite the exact retry after a lost reply',async()=>{
 const a=app();await settle();a.run("projectID='project';canManage=true");
 let release;
 const pending=new Promise(resolve=>release=resolve);
 a.responses.push({status:503,ok:false,json:()=>pending},{status:503,ok:false,json:async()=>({error:'temporarily_unavailable'})});
 const older=a.run('refreshRecovery()');await settle();
 await a.run("beginRecovery('publish','/v1/projects/project/snapshots/s/publications',{eligible:true})");
 const first=a.calls.at(-1);
 const notice=a.get('recovery-message').textContent;
 assert.match(notice,/Retry preserves/);
 release({error:'older_error'});await older;
 assert.equal(a.get('recovery-message').textContent,notice);
 assert.equal(a.get('retry-recovery').disabled,false);
 a.responses.push({status:503,ok:false,json:async()=>({error:'temporarily_unavailable'})});
 await a.get('retry-recovery').listeners.click();
 assert.equal(a.calls.at(-1).path,first.path);
 assert.equal(a.calls.at(-1).options.body,first.options.body);
});

test('recovery distinguishes source snapshots and separately retained publications',async()=>{
 const a=app();await settle();
 const view={snapshots:[{snapshot:{id:'s',state:'deleted'}}],restores:[],publications:[
  {publication:{id:'a',snapshot_id:'s',state:'released'},remote_reserved_mib:17},
  {publication:{id:'b',state:'released'},retention:'collected'},
 ]};
 a.run("projectID='project';canManage=true;recoveryData="+JSON.stringify(view)+";renderRecovery()");
 const [,retained,collected]=a.get('recovery-list').children;
 assert.equal(field(retained,'Source snapshot'),'s');
 assert.equal(field(retained,'Current remote reservation'),'17 MiB');
 assert.equal(field(collected,'Source snapshot'),'Unavailable');
});

test('declining local deletion after the publication warning sends no request',async()=>{
 const a=app();await settle();
 const before=a.calls.length;
 a.run("projectID='publications';canManage=true;window.confirm=text=>{window.promptText=text;return false;}");
 a.run("beginRecovery('delete','/v1/projects/publications/snapshots/s/delete',{eligible:true})");
 assert.match(a.run('window.promptText'),/Deleting a local snapshot leaves its publications and their remote reservations in place/);
 a.run("beginRecovery('delete','/v1/projects/publications/publications/p/delete',{eligible:true})");
 assert.match(a.run('window.promptText'),/Delete this publication\?.*after the grace period/);
 assert.equal(a.calls.length,before);
 assert.equal(a.run('recoveryRequest'),null);
});

test('snapshot source and captured disk sizes remain separate from current reservations',async()=>{
 const a=app();await settle();
 const manifest={root:{bytes:256},data:{bytes:512}};
 const view={snapshots:[
  {snapshot:{id:'s',source_machine_id:'source',state:'deleted',manifest},local_reserved_mib:0},
  {snapshot:{id:'pending'},local_reserved_mib:128},
  {snapshot:{id:'invalid',manifest},manifest_invalid:true},
  {snapshot:{id:'partial',manifest:{root:{bytes:256}}}}
 ],restores:[],publications:[]};
 a.run("projectID='project';canManage=true;recoveryData="+JSON.stringify(view)+";renderRecovery()");
 const [deleted,pending,invalid,partial]=a.get('recovery-list').children;
 assert.equal(field(deleted,'Source machine'),'source');
 assert.equal(field(deleted,'Captured disk sizes'),'Root 256 bytes, data 512 bytes');
 assert.equal(field(deleted,'Current local reservation'),'0 MiB');
 assert.equal(field(pending,'Current local reservation'),'128 MiB');
 for(const item of [pending,invalid,partial])assert.equal(field(item,'Captured disk sizes'),'Unavailable');
});

test('older imports keep their window on refresh and clear it on project change',async()=>{
 const a=app();await settle();
 const project='1'.repeat(32),cursor='2'.repeat(32),older='3'.repeat(32);
 const page=(operation,next)=>({ok:true,status:200,json:async()=>({
  project_id:project,snapshots:[],publications:[],next_restore_before:next,
  restores:[{operation_id:operation,machine_id:'m',publication_id:'p',actions:{}}]
 })});
 const latest='/v1/projects/'+project+'/snapshot-recovery?restore_page=1';
 a.run("projectID='"+project+"';canManage=true");
 a.responses.push(page(cursor,cursor),page(older),page(older),page(cursor,cursor),page(older));
 await a.run('refreshRecovery()');
 assert.equal(a.get('recovery-older').disabled,false);
 await a.get('recovery-older').listeners.click();
 assert.equal(a.get('recovery-older').disabled,true);
 assert.equal(a.get('recovery-latest').disabled,false);
 await a.run('refreshRecovery()');
 await a.get('recovery-latest').listeners.click();
 await a.get('recovery-older').listeners.click();
 const previous=latest+'&restore_before='+cursor;
 assert.deepEqual(a.calls.slice(-5).map(c=>c.path),[latest,previous,previous,latest,previous]);
 a.run("clearRecovery();projectID='other'");
 a.responses.push({ok:true,status:200,json:async()=>({project_id:'other',snapshots:[],publications:[],restores:[]})});
 await a.run('refreshRecovery()');
 assert.equal(a.calls.at(-1).path,'/v1/projects/other/snapshot-recovery?restore_page=1');
 assert.equal(a.get('recovery-pages').hidden,true);
});
