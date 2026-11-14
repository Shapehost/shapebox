import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
const source=await readFile(new URL('./idle_ui.js',import.meta.url),'utf8');
const {wakeForAccess,idleError,IdleUI}=await import('data:text/javascript;base64,'+Buffer.from(source).toString('base64'));
test('wake reauthorizes with fresh current incarnation; never reuses ticket',async()=>{
 const calls=[];let polls=0;const fresh={id:'m',generation:3,desired_state:'running',observed_state:'running',runtime_current:true};
 const api=async(path,method,body)=>{calls.push({path,method,body});if(method==='POST')return{status:'resuming'};return{machines:[++polls===1?{...fresh,runtime_current:false}:fresh]};};
 assert.equal(await wakeForAccess({api,project:'p',machine:'m',current:()=>true,pause:async()=>{}}),fresh);
 assert.equal(calls.filter(c=>c.method==='POST').length,1);assert.ok(calls.every(c=>!c.path.includes('ticket')));
});
test('capacity and explicit suspension do not spin or retry',async()=>{
 for(const reason of ['capacity_unavailable','resume_required']){let calls=0;
 await assert.rejects(wakeForAccess({api:async()=>{calls++;throw new Error(reason)},project:'p',machine:'m',current:()=>true}),new RegExp(reason));
 assert.equal(calls,1);assert.notEqual(idleError(new Error(reason)),idleError(new Error('other')));}
});
test('project/session invalidation discards late wake reply',async()=>{
 let finish,current=true;const promise=wakeForAccess({api:()=>new Promise(r=>finish=r),project:'p',machine:'m',current:()=>current});
 current=false;finish({status:'resuming'});assert.equal(await promise,null);
});
test('bounded waiting stops without repeated mutation',async()=>{
 let posts=0,gets=0;await assert.rejects(wakeForAccess({api:async(p,m)=>m==='POST'?(posts++,{status:'resuming'}):(gets++,{machines:[]}),project:'p',machine:'m',current:()=>true,pause:async()=>{},attempts:2}),/wake_pending/);
 assert.equal(posts,1);assert.equal(gets,2);
});
test('ambiguous keepalive retains key and disposal discards late outcome',async()=>{
 const ui=Object.create(IdleUI.prototype);Object.assign(ui,{dead:false,busy:false,manage:true,serial:0,controls:{},pendingKey:'stable',base:'/machine',note:{},refresh:async()=>{},api:async()=>{throw Error('lost')}});
 await ui.mutate('/keepalive-leases',{key:'stable'},true);assert.equal(ui.pendingKey,'stable');assert.match(ui.note.textContent,/Refresh status/);
 let finish;ui.api=()=>new Promise(r=>finish=r);const pending=ui.mutate('/wake',{});ui.dead=true;finish({status:'resuming'});await pending;assert.equal(ui.note.textContent,idleError(Error('lost')));
});

test('policy rendering uses readable labels, disabled limits and no internal operation IDs',()=>{
 const ui=Object.create(IdleUI.prototype), nodes=[];
 ui.state={replaceChildren(){nodes.length=0},append(...values){nodes.push(...values)}};
 ui.node=(tag,text)=>({tag,text});
 ui.renderState({policy:{idle_seconds:0,max_runtime_seconds:3600},suspension_reason:'max_runtime',wake_operation_id:'internal-secret-free-id',leases:[{id:'lease'}]});
 assert.deepEqual(nodes.slice(0,2),[{tag:'dt',text:'Idle limit'},{tag:'dd',text:'Disabled'}]);
 assert.ok(nodes.some(n=>n.text==='Maximum running interval reached'));
 assert.ok(nodes.some(n=>n.text==='No activity recorded'));
 assert.ok(nodes.some(n=>n.text==='1'));
 assert.ok(nodes.every(n=>!String(n.text).includes('internal-secret-free-id')&&!String(n.text).includes('max_runtime')));
});
test('explicit Wake reports successful HTTP refusal statuses without claiming acceptance',async()=>{
 for(const status of ['resume_required','capacity_unavailable']){
  const ui=Object.create(IdleUI.prototype);
  Object.assign(ui,{dead:false,busy:false,manage:true,serial:0,controls:{},base:'/machine',note:{},refresh:async()=>{},api:async()=>({status})});
  await ui.mutate('/wake',{});
  assert.equal(ui.note.textContent,idleError(new Error(status)));
  assert.doesNotMatch(ui.note.textContent,/Change accepted/);
 }
});
