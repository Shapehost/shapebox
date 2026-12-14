import test from 'node:test';
import assert from 'node:assert/strict';
import {Readable,Writable} from 'node:stream';
import {mkdtemp,writeFile,chmod,symlink,rm,realpath} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {liveTerminalPath,requiredChecks,validateRequest,immutableBinding,validateNext,validateChecks,privateFile,serve} from './persistent_workflow_browser.mjs';
const hex=c=>c.repeat(32);
function request(phase='initial',generation=1){return {phase,generation,project_id:hex('a'),foreign_project_id:hex('b'),machine_id:hex('c'),receipt_id:hex(phase==='initial'?'d':phase==='cold_restart'?'e':'f'),marker:hex('1'),origin:'https://example.test',ca_file:'/private/ca',file_sha256:'a'.repeat(64),file_bytes:65536,file_name:'workflow-'+hex('1'),data_path:'/data/workflow-'+hex('1'),package:'hello',package_version:'2.10-3',profiles:{operator:{user_id:hex('2'),state_dir:'/private/operator'},viewer:{user_id:hex('3'),state_dir:'/private/viewer'},foreign:{user_id:hex('4'),state_dir:'/private/foreign'}},required_checks:[...requiredChecks(phase)],receipt_path:'/private/result.json'};}
test('exact phases require all literal successful browser checks',()=>{
 for(const phase of ['initial','cold_restart','deleted']){
  const q=request(phase);validateRequest(q);const checks=Object.fromEntries(q.required_checks.map(k=>[k,true]));validateChecks(q,checks);
  for(const value of [false,1,'true',null])assert.throws(()=>validateChecks(q,{...checks,[q.required_checks[0]]:value}));
  assert.throws(()=>validateChecks(q,{...checks,unobserved:true}));const missing={...checks};delete missing[q.required_checks[0]];assert.throws(()=>validateChecks(q,missing));
 }
});
test('cold and deletion must retain original identities and advance exact phase',()=>{
 const first=request(),cold=request('cold_restart',2),deleted=request('deleted',2);validateNext(null,first);validateNext(first,cold);validateNext(cold,deleted);
 for(const key of ['origin','project_id','machine_id','file_sha256','marker','package_version']){const changed={...cold,[key]:'wrong'};assert.throws(()=>validateNext(first,changed));}
 assert.throws(()=>validateNext(null,cold));assert.throws(()=>validateNext(first,deleted));assert.throws(()=>validateNext(first,request('cold_restart',1)));assert.throws(()=>validateNext(cold,request('deleted',3)));assert.throws(()=>validateNext(first,{...cold,receipt_id:first.receipt_id}));assert.equal(immutableBinding(first),immutableBinding(cold));
});
test('requests reject downgraded TLS, incorrect profile and subset proof',()=>{
 for(const change of [{origin:'http://example.test'},{origin:'https://example.test/path'},{file_name:'other'},{file_bytes:1},{required_checks:[]},{foreign_project_id:hex('a')}])assert.throws(()=>validateRequest({...request(),...change}));
 const q=request();q.profiles.viewer.user_id=q.profiles.operator.user_id;assert.throws(()=>validateRequest(q));
});
test('private path refuses symlinks and public files',async()=>{
 const dir=await realpath(await mkdtemp(join(tmpdir(),'workflow-browser-')));await chmod(dir,0o700);try{const file=join(dir,'request');await writeFile(file,'{}',{mode:0o600});await privateFile(file);const link=join(dir,'link');await symlink(file,link);await assert.rejects(privateFile(link));await chmod(file,0o644);await assert.rejects(privateFile(file));}finally{await rm(dir,{recursive:true});}
});
test('stdio acknowledges only a completed phase and closes owned adapter',async()=>{
 let closed=0,called=0,out='';const adapter={async phase(path,nonce){called++;assert.equal(path,'/private/request');return {receipt_id:nonce,completed:true};},async close(){closed++;}};
 await serve(Readable.from([Buffer.from(JSON.stringify({request:'/private/request',receipt_id:hex('a')})+'\n')]),new Writable({write(chunk,encoding,done){out+=chunk;done();}}),adapter);
 assert.equal(called,1);assert.equal(closed,1);assert.deepEqual(JSON.parse(out),{receipt_id:hex('a'),completed:true});
});
test('stdio failure, extra data and oversized frame never acknowledge success',async()=>{
 for(const input of ['x'.repeat(4097),'{}\n{}\n',JSON.stringify({request:'/private/request',receipt_id:hex('a')})+'\n']){
  let out='',closed=false;const adapter={async phase(){throw Error('actual browser failure');},async close(){closed=true;}};
  await assert.rejects(serve(Readable.from([Buffer.from(input)]),new Writable({write(c,e,done){out+=c;done();}}),adapter));assert.equal(out,'');assert(closed);
 }
});

test('foreign terminal probes require the workflow machine and a live operator socket',()=>{
 const q=request();
 const path='/v1/projects/'+q.project_id+'/machines/'+q.machine_id+'/terminals/'+hex('7');
 const socket={url:'wss://example.test'+path+'/attach',protocol:'shapebox-terminal-v1',opened:true,closed:false,messages:2};
 assert.equal(liveTerminalPath(q,[{...socket,closed:true},socket]),path);
 for(const change of [{opened:false},{closed:true},{messages:0},{protocol:'shapebox-desktop-v1'},
  {url:socket.url.replace(q.project_id,q.foreign_project_id)},{url:socket.url.replace(q.machine_id,hex('9'))},
  {url:socket.url.replace('example.test','other.test')},{url:socket.url+'?ticket=invalid'}]){
  assert.throws(()=>liveTerminalPath(q,[{...socket,...change}]));
 }
 assert.throws(()=>liveTerminalPath(q,[socket,socket]));
 for(const phase of ['initial','cold_restart']){
  for(const name of ['cross_project_terminal_ticket_denied','cross_project_terminal_attach_denied']){
   const input=request(phase);
   assert(input.required_checks.includes(name));
   input.required_checks=input.required_checks.filter(key=>key!==name);
   assert.throws(()=>validateRequest(input));
  }
 }
});
