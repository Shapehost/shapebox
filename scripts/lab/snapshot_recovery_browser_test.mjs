import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,readdir,readFile,writeFile,chmod,symlink,rm,access} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {EventEmitter} from 'node:events';
import {confirmRecovery,publishCompletion,dropCancellation,privatePath,loadBrowser,main,finalizeAcceptance} from './snapshot_recovery_browser.mjs';
test('handoff rejects public files and symlinks, accepts private owned file',async()=>{const dir=await mkdtemp(join(tmpdir(),'recovery-driver-'));try{await chmod(dir,0o700);const file=join(dir,'handoff.json');await writeFile(file,'{}',{mode:0o600});await privatePath(dir,true);await privatePath(file);await chmod(file,0o644);await assert.rejects(privatePath(file));await chmod(file,0o600);const link=join(dir,'link');await symlink(file,link);await assert.rejects(privatePath(link));}finally{await rm(dir,{recursive:true,force:true});}});
test('missing browser fails instead of emitting completion or installing',async()=>{await assert.rejects(loadBrowser('/nonexistent/installed-playwright.mjs'),/unavailable/);});
test('driver requires explicit bounded input paths',async()=>{await assert.rejects(main([]),/required/);await assert.rejects(main(['--unknown','value']),/invalid/);});

test('diagnostics expose only allowlisted phase/class and cleanup booleans',async()=>{
 const {failureDiagnostic}=await import('./snapshot_recovery_browser.mjs');
 const secret='credential https://secret.example/token';
 const result=failureDiagnostic('cli_compare',{code:'ERR_ASSERTION',message:secret,actual:secret,stack:secret},{browser_closed:true,cli_state_removed:false,secret});
 assert.deepEqual(result,{completed:false,stage:'cli_compare',classification:'assertion_failed',cleanup:{browser_closed:true,cli_state_removed:false}});
 assert(!JSON.stringify(result).includes(secret));
 assert.equal(failureDiagnostic(secret,{message:secret}).stage,'unknown');
 assert.equal(failureDiagnostic('manifest_damage',{message:secret}).stage,'manifest_damage');
 assert.equal(failureDiagnostic('viewer_access',{name:'TimeoutError',message:secret}).classification,'browser_timeout');
});

test('cleanup failures reject before publishing any completion and still attempt both cleanups',async()=>{
 for(const which of ['browser','state']){
  const dir=await mkdtemp(join(tmpdir(),'recovery-finalize-'));const calls=[];
  try{
   await assert.rejects(finalizeAcceptance({closeBrowser:async()=>{calls.push('browser');if(which==='browser')throw Error('private browser failure');},removeOwnedState:async()=>{calls.push('state');if(which==='state')throw Object.assign(Error('private path'),{code:'EACCES'});},publish:()=>writeFile(join(dir,'completion.json'),'success')}),error=>{assert.equal(error.diagnostic.stage,'cleanup');assert(!JSON.stringify(error.diagnostic).includes('private'));return true;});
   assert.deepEqual(calls,['browser','state']);await assert.rejects(access(join(dir,'completion.json')),{code:'ENOENT'});
  }finally{await rm(dir,{recursive:true,force:true});}
 }
});
test('original failure phase survives cleanup failure and success waits for both cleanups',async()=>{
 const failure={completed:false,stage:'cli_compare',classification:'assertion_failed',cleanup:{}};
 await assert.rejects(finalizeAcceptance({failure,closeBrowser:async()=>{throw Error('close');},removeOwnedState:async()=>{},publish:async()=>assert.fail('published failed checks')}),error=>error.diagnostic.stage==='cli_compare'&&error.diagnostic.cleanup.cli_state_removed===true);
 const order=[];await finalizeAcceptance({closeBrowser:async()=>{order.push('browser');},removeOwnedState:async()=>{order.push('state');},publish:async()=>{order.push('publish');}});assert.deepEqual(order,['browser','state','publish']);
});

test('browser loader accepts named and default Chromium exports and rejects an unusable module',async()=>{
 const dir=await mkdtemp(join(tmpdir(),'browser-loader-'));
 try{
  for(const [name,source] of [
   ['named.mjs','export const chromium={launch:()=>42};'],
   ['default.cjs','module.exports={chromium:{launch:()=>42}};']
  ]){
   const path=join(dir,name);
   await writeFile(path,source);
   assert.equal((await loadBrowser(path)).chromium.launch(),42);
  }
  const invalid=join(dir,'invalid.mjs');
  await writeFile(invalid,'export const chromium={};');
  await assert.rejects(loadBrowser(invalid),/unavailable/);
 }finally{await rm(dir,{recursive:true,force:true});}
});

test('lost cancellation requires the exact accepted POST and a successful drop',async()=>{
 const url='https://localhost:8443/cancel';
 for(const fault of ['none','wrong URL','GET','refusal','network failure','drop failed']){
  const cdp=new EventEmitter();
  let command;
  cdp.send=async(method,args)=>{
   command={method,args};
   if(fault==='drop failed')throw Error('fixture');
  };
  const dropped=dropCancellation(cdp,url);
  cdp.emit('Fetch.requestPaused',{requestId:'first',request:{
   url:fault==='wrong URL'?url+'-other':url,method:fault==='GET'?'GET':'POST',postData:'original'
  },responseStatusCode:fault==='network failure'?undefined:fault==='refusal'?409:200});
  assert.equal(await dropped,fault==='none'?'original':null);
  assert.deepEqual(command,{method:'Fetch.failRequest',args:{requestId:'first',errorReason:'Failed'}});
  assert.equal(cdp.listenerCount('Fetch.requestPaused'),0);
 }
});

test('completion is private, published once and leaves no partial receipt',async()=>{
 const dir=await mkdtemp(join(tmpdir(),'snapshot-receipt-'));
 try{
  const path=join(dir,'completion.json');
  await assert.rejects(publishCompletion(path,{invalid:1n}),TypeError);
  assert.deepEqual(await readdir(dir),[]);
  const report={completed:true,api:true,desktop:true};
  await publishCompletion(path,report);
  await privatePath(path);
  await assert.rejects(publishCompletion(path,{completed:false}),{code:'EEXIST'});
  assert.deepEqual(JSON.parse(await readFile(path,'utf8')),report);
  assert.deepEqual(await readdir(dir),['completion.json']);
 }finally{await rm(dir,{recursive:true,force:true});}
});

test('recovery confirms only the expected action and warns about independent reservations',async()=>{
 const deletion='Delete this snapshot? Deleting a local snapshot leaves its publications and their remote reservations in place. Active holds remain until durable cleanup completes.';
 const cancellation='Request cancel? Active holds remain until durable cleanup completes.';
 for(const [action,type,message,accept] of [
  ['Delete','confirm',deletion,true],['Cancel','confirm',cancellation,true],
  ['Delete','confirm',cancellation,false],['Delete','confirm','Delete this snapshot?',false],
  ['Delete','alert',deletion,false],['Cancel','confirm',deletion,false]
 ]){
  const events=[];
  let emit;
  const page={waitForEvent:name=>new Promise(resolve=>{events.push(name);emit=resolve;})};
  const button={click:async()=>{
   events.push('click');
   emit({type:()=>type,message:()=>message,accept:async()=>events.push('accept'),dismiss:async()=>events.push('dismiss')});
  }};
  const result=confirmRecovery(page,button,action);
  if(accept)await result;
  else await assert.rejects(result,/Unexpected recovery confirmation/);
  assert.deepEqual(events,['dialog','click',accept?'accept':'dismiss']);
 }
});
