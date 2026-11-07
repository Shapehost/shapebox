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
 const context=vm.createContext({document:{getElementById:get,createElement:()=>new Element()},location:{pathname:'/login',assign(){}},history:{replaceState(){}},window:{addEventListener(){}},crypto:{randomUUID:()=> 'stable-key'},fetch:async(path,options)=>{calls.push({path,options});return responses.shift()||{status:401,ok:false,json:async()=>({error:'unauthorized'})};}});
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
