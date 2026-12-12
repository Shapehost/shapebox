import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,writeFile,chmod,symlink,rm,access} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {privatePath,loadBrowser,main,finalizeAcceptance} from './snapshot_recovery_browser.mjs';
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
