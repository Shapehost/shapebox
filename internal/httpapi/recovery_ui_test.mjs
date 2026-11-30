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
 assert.deepEqual(rows.map(r=>[r.children[0].textContent,field(r,'Fork disclosure')]),[
  ['Snapshot s-linux',linuxFork.summary],['Snapshot s-old',androidFork.summary],['Snapshot s-new',androidFork.summary],['Snapshot s-gone',fallback],['Snapshot s-future',fallback],['Snapshot s-blank',fallback],
  ['Publication p-linux',linuxFork.summary],['Publication p-orphan',fallback]]);
 assert.equal(rows.some(r=>field(r,'Android fork disclosure')!==undefined),false);
});
test('restore answers show the returned fork disclosure; other recovery actions do not',async()=>{
 const refresh=()=>({status:200,ok:true,json:async()=>({snapshots:[],publications:[],restores:[]})});
 const reply=body=>({status:202,ok:true,json:async()=>body});
 const restore=async(a,path,body)=>{a.responses.push(reply(body),refresh());await a.run("beginRecovery('restore','"+path+"',{eligible:true})");return a.get('recovery-message').textContent;};
 const a=app();await settle();a.run("projectID='project';canManage=true");const fallback=a.run('forkDisclosureText(undefined)');
 let m=await restore(a,'/v1/projects/project/snapshots/s/restore',{machine:{id:'m1'},fork_disclosure:linuxFork});
 assert.ok(m.startsWith('Fork disclosure: '+linuxFork.summary+' Request accepted'),m);
 m=await restore(a,'/v1/projects/project/publications/p/restore',{machine:{id:'m2'},fork_disclosure:androidFork});
 assert.ok(m.startsWith('Fork disclosure: '+androidFork.summary+' Request accepted'),m);
 m=await restore(a,'/v1/projects/project/snapshots/s/restore',{machine:{id:'m3'}});
 assert.ok(m.startsWith('Fork disclosure: '+fallback+' Request accepted'),m);
 m=await restore(a,'/v1/projects/project/snapshots/s/restore',{machine:{id:'m4'},fork_disclosure:{version:1,summary:7}});
 assert.ok(m.startsWith('Fork disclosure: '+fallback+' Request accepted'),m);
 for(const path of ['/v1/projects/project/machines/m/publication-restore-abort','/v1/projects/project/snapshots/s/publications','/v1/projects/project/publications/p/restore-abort']){
  a.responses.push(reply({machine:{id:'m'},fork_disclosure:linuxFork}),refresh());await a.run("beginRecovery('publish','"+path+"',{eligible:true})");
  assert.doesNotMatch(a.get('recovery-message').textContent,/Fork disclosure/);
 }
});
