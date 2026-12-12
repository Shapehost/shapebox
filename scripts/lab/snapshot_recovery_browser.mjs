#!/usr/bin/env node
// Opt-in CP-only seeded-schema acceptance. No node, helper or runtime operations.
import assert from 'node:assert/strict';
import {readFile,writeFile,lstat,mkdir,rename,rm} from 'node:fs/promises';
import {resolve,dirname,join,isAbsolute} from 'node:path';
import {pathToFileURL} from 'node:url';
import {randomBytes} from 'node:crypto';
import {spawnSync} from 'node:child_process';

export async function privatePath(path,directory=false){assert(isAbsolute(path)&&resolve(path)===path,'absolute clean path required');const s=await lstat(path);assert(!s.isSymbolicLink()&&(directory?s.isDirectory():s.isFile())&&s.uid===process.getuid()&&(s.mode&0o777)===(directory?0o700:0o600),'private owner-only path required');return s;}
export async function loadBrowser(explicit){
 const candidates=explicit?[explicit]:['playwright','/Users/cristian/.cache/codex-runtimes/codex-primary-runtime/dependencies/node/node_modules/playwright/index.mjs'];
 for(const name of candidates){
  try{
   // Let import select Playwright's ESM export. An explicit CommonJS
   // entry point can instead expose Chromium through the default export.
   const mod=await import(isAbsolute(name)?pathToFileURL(name).href:name);
   const api=mod.chromium?mod:mod.default;
   if(typeof api?.chromium?.launch==='function')return api;
  }catch{}
 }
 throw Error('Installed Playwright library unavailable; supply --playwright absolute module path. No packages were installed.');
}
const diagnosticStages=new Set(['browser_context','operator_login','projection_checks','desktop_render','mobile_render','cli_setup','cli_login','cli_human','cli_json','cli_compare','cli_logout','cancellation_retry','stale_snapshot','stale_publication','project_fencing','membership_revocation','viewer_access','foreign_access','completion','cleanup']);
export function failureDiagnostic(stage,error,cleanup={browser_closed:false,cli_state_removed:false}) {
 const classification=error?.name==='TimeoutError'?'browser_timeout':error?.code==='ERR_ASSERTION'?'assertion_failed':['EACCES','EPERM','ENOENT','EEXIST','ENOSPC'].includes(error?.code)?'filesystem_error':'check_failed';
 return {completed:false,stage:diagnosticStages.has(stage)?stage:'unknown',classification,cleanup:{browser_closed:cleanup.browser_closed===true,cli_state_removed:cleanup.cli_state_removed===true}};
}
// Cleanup is part of acceptance. Publication is unreachable until both resources
// are closed; injected operations let tests exercise real failure ordering.
export async function finalizeAcceptance({closeBrowser,removeOwnedState,publish,failure=null,cleanup={browser_closed:false,cli_state_removed:false}}) {
 try{await closeBrowser();cleanup.browser_closed=true;}catch(error){if(!failure)failure=failureDiagnostic('cleanup',error,cleanup);}
 try{await removeOwnedState();cleanup.cli_state_removed=true;}catch(error){if(!failure)failure=failureDiagnostic('cleanup',error,cleanup);}
 if(failure){failure.cleanup={...cleanup};const error=new Error('Recovery acceptance failed');error.diagnostic=failure;throw error;}
 try{await publish();}catch(error){const safe=new Error('Recovery completion publication failed');safe.diagnostic=failureDiagnostic('completion',error,cleanup);throw safe;}
}
export async function main(args){
 const options={};for(let i=0;i<args.length;i+=2){assert(['--handoff','--vmctl','--output','--playwright'].includes(args[i])&&args[i+1]&&!options[args[i]],'invalid arguments');options[args[i]]=args[i+1];}
 for(const name of ['--handoff','--vmctl','--output'])assert(options[name],name+' required');
 const handoff=options['--handoff'],output=options['--output'];await privatePath(dirname(handoff),true);await privatePath(handoff);await privatePath(output,true);
 const h=JSON.parse(await readFile(handoff,'utf8'));const origin=new URL(h.origin);assert(origin.protocol==='https:'&&['127.0.0.1','[::1]','localhost'].includes(origin.hostname)&&origin.pathname==='/'&&!origin.username&&!origin.password,'fixture must use literal loopback TLS');
 for(const key of ['ca_file','control_file','control_result_file','completion_file'])assert(dirname(h[key])===dirname(handoff)&&isAbsolute(h[key]),'fixture path outside private handoff');await privatePath(h.ca_file);
 assert(isAbsolute(options['--vmctl']),'absolute vmctl path required');
 const {chromium}=await loadBrowser(options['--playwright']);const browser=await chromium.launch({headless:true});
 let ownedCLIState=null,stage="browser_context",failure=null;const cleanupOutcome={browser_closed:false,cli_state_removed:true};
 const report={scope:'seeded control-plane browser and CLI; no runtime or off-host durability proof',browser_certificate_qualification:false,cli_ca_validation:true,desktop:false,mobile:false,api:false,cli:false,stale_actions:false,completed:false};
 try{
 const context=await browser.newContext({ignoreHTTPSErrors:true,viewport:{width:1440,height:900}});const page=await context.newPage();page.setDefaultTimeout(15000);
 async function login(email){await page.goto(h.origin+'/login');await page.locator('#email').fill(email);await page.locator('#password').fill(h.password);await page.locator('#submit').click();await page.locator('#workspace').waitFor({state:'visible'});await page.locator('#password').evaluate(input=>input.value='');}
 async function api(path,method='GET',body){return page.evaluate(async({path,method,body})=>{const headers={};if(method!=='GET'){const session=await fetch('/v1/session',{credentials:'same-origin',cache:'no-store'}).then(r=>r.json());headers['Content-Type']='application/json';headers['X-CSRF-Token']=session.csrf;}const response=await fetch(path,{method,headers,credentials:'same-origin',cache:'no-store',body:body===undefined?undefined:JSON.stringify(body)});return {status:response.status,value:await response.json()};},{path,method,body});}
 const base='/v1/projects/'+encodeURIComponent(h.project_id),ids=h.fixture_ids;
 const snapshot=(v,id)=>v.snapshots.find(s=>s.snapshot.id===id);const publication=(v,id)=>v.publications.find(p=>p.publication.id===id);
 stage="operator_login";await login(h.email);await page.locator('#project-select').selectOption(h.project_id);await page.locator('#recovery-list li').first().waitFor();
 stage='projection_checks';let v=(await api(base+'/snapshot-recovery')).value;
 assert.equal(snapshot(v,ids.ready_snapshot).local_reserved_mib,256);assert.equal(snapshot(v,ids.deleted_snapshot).local_available,false);assert.equal(snapshot(v,ids.deleted_snapshot).local_reserved_mib,0);assert.equal(snapshot(v,ids.held_snapshot).actions.delete.eligible,false);
 const released=publication(v,ids.released_publication);assert.equal(released.publication.state,'released');assert.equal(released.remote_reserved_mib,256);assert.equal(released.staging_reserved_mib,0);assert.equal(released.source_reference_held,false);assert.equal(released.off_host_durable,false);
 const cleanup=publication(v,ids.cleanup_publication);assert.equal(cleanup.source_reference_held,false);assert.equal(cleanup.remote_reserved_mib,256);assert.equal(cleanup.staging_reserved_mib,0);assert.equal(cleanup.publication.remote_cleanup_required,true);report.api=true;
 const row=id=>page.locator('#recovery-list li').filter({has:page.locator('strong',{hasText:id})});
 assert.match(await row(ids.released_publication).innerText(),/Verified; source export released/);assert.match(await row(ids.released_publication).innerText(),/256 MiB/);assert(await row(ids.held_snapshot).getByRole('button',{name:'Delete',exact:true}).isDisabled());
 assert.equal(await page.locator('#machine-template img').count(),0);assert.match(await page.locator('#machine-template').textContent(),/<img src=x onerror=alert\(1\)>/);
 await page.addStyleTag({content:'#identity{visibility:hidden}'});
 stage='desktop_render';await page.screenshot({path:join(output,'desktop.png'),fullPage:true});report.desktop=true;
 stage='mobile_render';await page.setViewportSize({width:390,height:844});assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),'mobile horizontal overflow');await row(ids.released_publication).scrollIntoViewIfNeeded();await page.screenshot({path:join(output,'mobile.png'),fullPage:true});report.mobile=true;await page.setViewportSize({width:1440,height:900});
 // Keep CLI credentials in stdin and owner-only client state; never log output.
 stage='cli_setup';const state=join(output,'cli-state');await mkdir(state,{mode:0o700});ownedCLIState=state;cleanupOutcome.cli_state_removed=false;
 const flags=['--origin',h.origin,'--ca-file',h.ca_file,'--state-dir',state];
 function cli(command,extra=[],input){const r=spawnSync(options['--vmctl'],['user',command,...flags,...extra],{input,encoding:'utf8',timeout:30000,maxBuffer:2<<20});assert.equal(r.status,0,'CLI command failed (private output suppressed)');return r.stdout;}
 stage='cli_login';cli('login',['--email',h.email,'--password-stdin'],h.password+'\n');stage='cli_human';const human=cli('snapshot-recovery',['--project',h.project_id]);assert.match(human,/verified; source export released/);assert.match(human,/off-host durability NOT qualified/);stage='cli_json';const json=JSON.parse(cli('snapshot-recovery',['--project',h.project_id,'--json']));stage='cli_compare';for(const category of ['snapshots','publications','restores'])assert.deepEqual(json[category],v[category]);assert.equal(json.project_id,v.project_id);stage='cli_logout';cli('logout');report.cli=true;
 async function control(action){const id=randomBytes(8).toString('hex');const temporary=h.control_file+'.driver';await writeFile(temporary,JSON.stringify({id,action}),{mode:0o600,flag:'wx'});await rename(temporary,h.control_file);const end=Date.now()+15000;while(Date.now()<end){try{await privatePath(h.control_result_file);const r=JSON.parse(await readFile(h.control_result_file,'utf8'));if(r.id===id&&r.completed===true)return;}catch(e){if(e.code!=='ENOENT')throw e;}await new Promise(r=>setTimeout(r,100));}throw Error('fixture control timeout');}
 page.on('dialog',d=>d.accept());
 // Lose only the first accepted cancellation reply; retry must keep its key.
 stage='cancellation_retry';const cancelPath=base+'/publications/'+ids.pending_publication+'/cancel';let firstBody,accepted;
 await page.route(h.origin+cancelPath,async route=>{firstBody=route.request().postData();accepted=await (await route.fetch()).json();await route.abort('failed');});
 await row(ids.pending_publication).getByRole('button',{name:'Cancel',exact:true}).click();await page.locator('#retry-recovery').waitFor({state:'visible'});await page.waitForFunction(()=>!document.getElementById('retry-recovery').disabled);await page.unroute(h.origin+cancelPath);
 const retry=page.waitForRequest(r=>new URL(r.url()).pathname===cancelPath);await page.locator('#retry-recovery').click();assert.equal((await retry).postData(),firstBody);await page.locator('#retry-recovery').waitFor({state:'hidden'});assert(accepted,'first cancellation response missing');v=(await api(base+'/snapshot-recovery')).value;assert.equal(publication(v,ids.pending_publication).remote_reserved_mib,0);
 for(const [action,id,button,path]of [['hold_snapshot',ids.stale_snapshot,'Delete',base+'/snapshots/'+ids.stale_snapshot+'/delete'],['verify_publication',ids.stale_publication,'Cancel',base+'/publications/'+ids.stale_publication+'/cancel']]){
  stage=action==='hold_snapshot'?'stale_snapshot':'stale_publication';const refreshed=page.waitForResponse(r=>new URL(r.url()).pathname===base+'/snapshot-recovery');await page.locator('#refresh-recovery').click();await refreshed;await page.waitForFunction('recoveryBusy===false && recoveryRequest===null');assert(await row(id).getByRole('button',{name:button,exact:true}).isEnabled());await control(action);const response=page.waitForResponse(r=>new URL(r.url()).pathname===path);await row(id).getByRole('button',{name:button,exact:true}).click();assert.equal((await response).status(),409);await page.waitForFunction(()=>document.getElementById('recovery-message').textContent.includes('Request rejected'));
 }
 report.stale_actions=true;
 stage='project_fencing';await page.locator('#project-select').selectOption(h.empty_project_id);await page.waitForFunction(()=>document.getElementById('recovery-list').textContent.includes('No snapshots'));assert(!(await page.locator('#recovery-list').textContent()).includes(ids.released_publication));
 await page.locator('#project-select').selectOption(h.project_id);await page.locator('#recovery-list li').first().waitFor();stage='membership_revocation';await control('revoke_operator');await page.locator('#refresh-recovery').click();await page.locator('#recovery-area').waitFor({state:'hidden'});assert.equal(await page.locator('#recovery-list li').count(),0);
 for(const email of [h.viewer_email,h.foreign_email]){stage=email===h.viewer_email?'viewer_access':'foreign_access';const loggedOut=page.waitForEvent('load');await page.locator('#logout').click();await loggedOut;await login(email);assert.equal((await api(base+'/snapshot-recovery')).status,403);assert.equal(await page.locator('#recovery-list li').count(),0);}
 stage='completion';await context.close();
 }catch(error){failure=failureDiagnostic(stage,error,cleanupOutcome);}finally{
 try{await finalizeAcceptance({closeBrowser:()=>browser.close(),removeOwnedState:async()=>{if(ownedCLIState)await rm(ownedCLIState,{recursive:true,force:false});},failure,cleanup:cleanupOutcome,publish:async()=>{
 report.completed=true;
 await writeFile(join(output,'result.json'),JSON.stringify(report,null,2),{mode:0o600,flag:'wx'});
 await writeFile(h.completion_file,JSON.stringify(report),{mode:0o600,flag:'wx'});
 console.log('Seeded control-plane desktop/mobile/API/CLI checks completed.');
 }});}catch(error){const diagnostic=error.diagnostic||failureDiagnostic('cleanup',error,cleanupOutcome);try{await writeFile(join(output,'failure.json'),JSON.stringify(diagnostic,null,2),{mode:0o600,flag:'wx'});}catch{}console.error('Snapshot recovery diagnostic: '+JSON.stringify(diagnostic));throw new Error('Recovery acceptance failed');}
 }

}
if(process.argv[1]&&import.meta.url===pathToFileURL(resolve(process.argv[1])).href)main(process.argv.slice(2)).catch(()=>{console.error('Snapshot recovery acceptance failed; no completion receipt written. Private error details suppressed.');process.exitCode=1;});
