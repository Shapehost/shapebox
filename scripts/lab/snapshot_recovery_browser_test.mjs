import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,writeFile,chmod,symlink,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {privatePath,loadBrowser,main} from './snapshot_recovery_browser.mjs';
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
