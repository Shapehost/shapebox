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
