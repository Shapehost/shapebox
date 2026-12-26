#!/usr/bin/env node
// Opt-in CP-only seeded-schema acceptance. No node, helper or runtime operations.
import assert from 'node:assert/strict';
import {readFile,writeFile,link,open,lstat,mkdir,rename,rm,unlink} from 'node:fs/promises';
import {resolve,dirname,join,isAbsolute} from 'node:path';
import {pathToFileURL} from 'node:url';
import {createHash,randomBytes,X509Certificate} from 'node:crypto';
import {spawnSync} from 'node:child_process';

export async function confirmRecovery(page,button,action){
 const expected={
  Delete:'Delete this snapshot? Deleting a local snapshot leaves its publications and their remote reservations in place. Active holds remain until durable cleanup completes.',
  Cancel:'Request cancel? Active holds remain until durable cleanup completes.'
 }[action];
 assert.equal(typeof expected,'string');
 const handled=page.waitForEvent('dialog').then(async dialog=>{
  if(dialog.type()!=='confirm'||dialog.message()!==expected){
   await dialog.dismiss();
   assert.fail('Unexpected recovery confirmation');
  }
  await dialog.accept();
 });
 await Promise.all([handled,button.click()]);
}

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
const diagnosticStages=new Set(['browser_context','operator_login','projection_checks','desktop_render','mobile_render','cli_setup','cli_login','cli_human','cli_json','cli_compare','cli_logout','cancellation_retry','stale_snapshot','stale_publication','manifest_damage','restore_paging','project_fencing','membership_revocation','viewer_access','foreign_access','completion','cleanup']);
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
// Go polls this path while the driver runs. Publish the entire receipt
// once so a reader can never see a partially written JSON document.
export async function publishCompletion(path,report){
 const tmp=path+'.'+randomBytes(16).toString('hex');
 const file=await open(tmp,'wx',0o600);
 try{
  try{await file.writeFile(JSON.stringify(report));}finally{await file.close();}
  await link(tmp,path);
 }finally{await unlink(tmp);}
}

// Use Chromium's response stage so the original request runs under
// the dashboard's TLS and session settings. Never return response data.
export function dropCancellation(cdp,url){
 return new Promise(resolve=>{
  cdp.once('Fetch.requestPaused',event=>{
   const valid=event.request.url===url&&event.request.method==='POST'&&
    event.responseStatusCode>=200&&event.responseStatusCode<300;
   cdp.send('Fetch.failRequest',{requestId:event.requestId,errorReason:'Failed'})
    .then(()=>resolve(valid?event.request.postData:null),()=>resolve(null));
  });
 });
}

export async function main(args){
 const options={};for(let i=0;i<args.length;i+=2){assert(['--handoff','--vmctl','--output','--playwright'].includes(args[i])&&args[i+1]&&!options[args[i]],'invalid arguments');options[args[i]]=args[i+1];}
 for(const name of ['--handoff','--vmctl','--output'])assert(options[name],name+' required');
 const handoff=options['--handoff'],output=options['--output'];await privatePath(dirname(handoff),true);await privatePath(handoff);await privatePath(output,true);
 const h=JSON.parse(await readFile(handoff,'utf8'));const origin=new URL(h.origin);assert(origin.protocol==='https:'&&['127.0.0.1','[::1]','localhost'].includes(origin.hostname)&&origin.pathname==='/'&&!origin.username&&!origin.password,'fixture must use literal loopback TLS');
 for(const key of ['ca_file','control_file','control_result_file','completion_file'])assert(dirname(h[key])===dirname(handoff)&&isAbsolute(h[key]),'fixture path outside private handoff');await privatePath(h.ca_file);
 assert(isAbsolute(options['--vmctl']),'absolute vmctl path required');
 const certificate=new X509Certificate(await readFile(h.ca_file));
 const pin=createHash('sha256').update(certificate.publicKey.export({type:'spki',format:'der'})).digest('base64');
 const {chromium}=await loadBrowser(options['--playwright']);
 const browser=await chromium.launch({headless:true,args:['--ignore-certificate-errors-spki-list='+pin]});
 let ownedCLIState=null,stage="browser_context",failure=null;const cleanupOutcome={browser_closed:false,cli_state_removed:true};
 const report={scope:'seeded control-plane browser and CLI; no runtime or off-host durability proof',browser_certificate_qualification:false,cli_ca_validation:true,desktop:false,mobile:false,api:false,cli:false,stale_actions:false,restore_blocked:false,manifest_damage:false,restore_paging:false,completed:false};
 try{
 const context=await browser.newContext({serviceWorkers:'block',viewport:{width:1440,height:900}});
 let foreign=false;
 await context.route('**/*',route=>{
  if(new URL(route.request().url()).origin===origin.origin)return route.continue();
  foreign=true;
  return route.abort();
 });
 const page=await context.newPage();page.setDefaultTimeout(15000);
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
 assert.equal(released.publication.snapshot_id,ids.deleted_snapshot);
 const field=async(id,label)=>{
  const value=row(id).locator('dt').filter({hasText:label}).locator('xpath=following-sibling::dd[1]');
  assert(await value.isVisible(),'Recovery field is hidden: '+label);
  return value.innerText();
 };
 // Historical durability survives deletion. Current availability must not.
 const localStates=[[ids.ready_snapshot,true],[ids.deleted_snapshot,false]];
 // Both admitted captures lack an immutable initramfs. Check the real
 // disabled controls without forcing a click or submitting a restore.
 const prerequisite='This snapshot cannot be restored. Capture a new snapshot from a profile with a pinned immutable initramfs.';
 const checkLocalStates=async()=>{
  for(const [id,item] of [[ids.ready_snapshot,snapshot(v,ids.ready_snapshot)],[ids.released_publication,released]]){
   assert.equal(item.actions.restore.eligible,false);
   assert.equal(item.actions.restore.reason,prerequisite);
   assert.equal(item.restore_references,0);
   assert.equal(await field(id,/^Restore references$/),'0');
   const button=row(id).getByRole('button',{name:'Restore',exact:true});
   const reason=button.locator('xpath=following-sibling::p[1]');
   assert(await button.isVisible() && await button.isDisabled());
   assert(await reason.isVisible());
   assert.equal(await reason.innerText(),prerequisite);
  }
  // An unrelated action must remain usable by this operator.
  assert(await row(ids.ready_snapshot).getByRole('button',{name:'Delete',exact:true}).isEnabled());
  for(const [id,available] of localStates){
   const item=snapshot(v,id);
   assert.equal(item.consistency,'offline');
   assert.equal(item.durability,'local_ready');
   assert.equal(item.local_available,available);
   assert.equal(await field(id,/^Consistency$/),item.consistency);
   assert.equal(await field(id,/^Historical durability$/),item.durability);
   assert.equal(await field(id,/^Local available$/),available?'Yes':'No');
  }
 };
 await checkLocalStates();
 assert.equal(await field(ids.released_publication,/^Source snapshot$/),ids.deleted_snapshot);
 const machine=snapshot(v,ids.deleted_snapshot).snapshot.source_machine_id;
 assert(machine);
 assert.equal(await field(ids.deleted_snapshot,/^Source machine$/),machine);
 assert.equal(await field(ids.deleted_snapshot,/^Captured disk sizes$/),'Root 134217728 bytes, data 134217728 bytes');
 assert.equal(await field(ids.deleted_snapshot,/^Current local reservation$/),'0 MiB');
 assert.match(await row(ids.released_publication).innerText(),/Verified; source export released/);assert.match(await row(ids.released_publication).innerText(),/256 MiB/);assert(await row(ids.held_snapshot).getByRole('button',{name:'Delete',exact:true}).isDisabled());
 assert.equal(await page.locator('#machine-template img').count(),0);assert.match(await page.locator('#machine-template').textContent(),/<img src=x onerror=alert\(1\)>/);
 await page.addStyleTag({content:'#identity{visibility:hidden}'});
 stage='desktop_render';await page.screenshot({path:join(output,'desktop.png'),fullPage:true});report.desktop=true;
 stage='mobile_render';await page.setViewportSize({width:390,height:844});await checkLocalStates();assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),'mobile horizontal overflow');await row(ids.released_publication).scrollIntoViewIfNeeded();await page.screenshot({path:join(output,'mobile.png'),fullPage:true});report.mobile=true;await page.setViewportSize({width:1440,height:900});
 report.restore_blocked=true;
 // Keep CLI credentials in stdin and owner-only client state; never log output.
 stage='cli_setup';const state=join(output,'cli-state');await mkdir(state,{mode:0o700});ownedCLIState=state;cleanupOutcome.cli_state_removed=false;
 const flags=['--origin',h.origin,'--ca-file',h.ca_file,'--state-dir',state];
 function cli(command,extra=[],input){const r=spawnSync(options['--vmctl'],['user',command,...flags,...extra],{input,encoding:'utf8',timeout:30000,maxBuffer:2<<20});assert.equal(r.status,0,'CLI command failed (private output suppressed)');return r.stdout;}
 stage='cli_login';cli('login',['--email',h.email,'--password-stdin'],h.password+'\n');stage='cli_human';const human=cli('snapshot-recovery',['--project',h.project_id]);
 for(const [id,available] of localStates){
  const expected='Snapshot '+id+': '+snapshot(v,id).snapshot.state+'; consistency offline; historical durability local_ready; local available '+available;
  assert(human.split('\n').includes(expected),'CLI recovery row disagrees with snapshot state');
 }
 assert.match(human,/verified; source export released/);assert.match(human,/off-host durability NOT qualified/);assert(human.includes('Source machine: "'+machine+'"'));assert(human.includes('Captured disk sizes: root 134217728 bytes, data 134217728 bytes'));assert(human.includes('Source snapshot: "'+ids.deleted_snapshot+'"'));assert(human.includes('Deleting a local snapshot leaves its publications and their remote reservations in place.'));stage='cli_json';const json=JSON.parse(cli('snapshot-recovery',['--project',h.project_id,'--json']));stage='cli_compare';for(const category of ['snapshots','publications','restores'])assert.deepEqual(json[category],v[category]);assert.equal(json.project_id,v.project_id);
 async function control(action){const id=randomBytes(8).toString('hex');const temporary=h.control_file+'.driver';await writeFile(temporary,JSON.stringify({id,action}),{mode:0o600,flag:'wx'});await rename(temporary,h.control_file);const end=Date.now()+15000;while(Date.now()<end){try{await privatePath(h.control_result_file);const r=JSON.parse(await readFile(h.control_result_file,'utf8'));if(r.id===id&&r.completed===true)return;}catch(e){if(e.code!=='ENOENT')throw e;}await new Promise(r=>setTimeout(r,100));}throw Error('fixture control timeout');}
 // Lose only the first accepted cancellation reply; retry must keep its key.
 stage='cancellation_retry';const cancelPath=base+'/publications/'+ids.pending_publication+'/cancel';
 const cdp=await context.newCDPSession(page);
 await cdp.send('Fetch.enable',{patterns:[{urlPattern:h.origin+cancelPath,requestStage:'Response'}]});
 const dropped=dropCancellation(cdp,h.origin+cancelPath);
 await confirmRecovery(page,row(ids.pending_publication).getByRole('button',{name:'Cancel',exact:true}),'Cancel');
 await page.locator('#retry-recovery').waitFor({state:'visible'});
 await page.waitForFunction(()=>!document.getElementById('retry-recovery').disabled);
 const firstBody=await Promise.race([dropped,page.waitForTimeout(5000).then(()=>null,()=>null)]);
 assert(firstBody,'first cancellation was not accepted and dropped');
 await cdp.detach();
 const retry=page.waitForRequest(r=>new URL(r.url()).pathname===cancelPath);await page.locator('#retry-recovery').click();assert.equal((await retry).postData(),firstBody);await page.locator('#retry-recovery').waitFor({state:'hidden'});v=(await api(base+'/snapshot-recovery')).value;assert.equal(publication(v,ids.pending_publication).remote_reserved_mib,0);
 for(const [action,id,button,path]of [['hold_snapshot',ids.stale_snapshot,'Delete',base+'/snapshots/'+ids.stale_snapshot+'/delete'],['verify_publication',ids.stale_publication,'Cancel',base+'/publications/'+ids.stale_publication+'/cancel']]){
  stage=action==='hold_snapshot'?'stale_snapshot':'stale_publication';const refreshed=page.waitForResponse(r=>new URL(r.url()).pathname===base+'/snapshot-recovery');await page.locator('#refresh-recovery').click();await refreshed;await page.waitForFunction('recoveryBusy===false && recoveryRequest===null');assert(await row(id).getByRole('button',{name:button,exact:true}).isEnabled());await control(action);
  const [response]=await Promise.all([
   page.waitForResponse(r=>new URL(r.url()).pathname===path),
   confirmRecovery(page,row(id).getByRole('button',{name:button,exact:true}),button)
  ]);
  assert.equal(response.status(),409);await page.waitForFunction(()=>document.getElementById('recovery-message').textContent.includes('Request rejected'));
 }
 report.stale_actions=true;
 // Refresh existing rows after the fixture replaces only their manifests.
 stage='manifest_damage';
 await control('damage_manifests');
 await page.locator('#refresh-recovery').click();
 // A manual refresh does not set the mutation flags. Wait for both
 // damaged records in the newly rendered recovery view.
 await page.waitForFunction(ids=>ids.every(id=>
  recoveryData?.snapshots?.some(item=>item.snapshot.id===id&&item.manifest_invalid===true)
 ),[ids.stale_snapshot,ids.deleted_snapshot]);
 const after=(await api(base+'/snapshot-recovery')).value;
 const damagedHuman=cli('snapshot-recovery',['--project',h.project_id]);
 const damagedJSON=JSON.parse(cli('snapshot-recovery',['--project',h.project_id,'--json']));
 for(const key of ['snapshots','publications'])assert.deepEqual(damagedJSON[key],after[key]);
 const lines=damagedHuman.split('\n');
 const damaged=[[ids.stale_snapshot,'ready',256,1],[ids.deleted_snapshot,'deleted',0,0]];
 for(const [id,state,charge,refs] of damaged){
  const item=snapshot(after,id);
  assert.equal(item.snapshot.state,state);
  assert.equal(item.manifest_invalid,true);
  assert.equal(item.local_available,false);
  assert.equal(item.consistency,'unknown');
  assert.equal(item.durability,'unknown');
  assert.equal(item.local_reserved_mib,charge);
  assert.equal(item.transfer_references,refs);
  const first=lines.indexOf('Snapshot '+id+': '+state+'; consistency unknown; historical durability unknown; local available false');
  assert(first>=0);
  assert.equal(lines[first+2],'  Captured disk sizes: unavailable');
  assert.equal(lines[first+3],'  Current local reservation: '+charge+' MiB; restore references 0; transfer references '+refs);
  for(const action of ['restore','publish','delete']){
   const {eligible,reason}=item.actions[action];
   assert.equal(eligible,false);
   assert.match(reason,/manifest failed validation/);
   assert(lines.slice(first+4,first+7).includes('  '+action+': unavailable — '+reason));
  }
 }
 const retained=publication(after,ids.released_publication);
 assert.equal(retained.remote_reserved_mib,256);
 assert.equal(retained.actions.restore.eligible,false);
 assert.match(retained.actions.restore.reason,/source snapshot manifest/);
 const pubStart=lines.findIndex(line=>line.startsWith('Publication '+ids.released_publication+': verified; source export released;'));
 assert(pubStart>=0);
 assert.match(lines[pubStart+2],/^  Current remote reservation: 256 MiB; staging 0 MiB;/);
 assert(lines.slice(pubStart+4,pubStart+8).includes('  restore: unavailable — '+retained.actions.restore.reason));
 assert.equal(snapshot(after,ids.ready_snapshot).actions.delete.eligible,true);
 for(const [width,height] of [[1440,900],[390,844]]){
  await page.setViewportSize({width,height});
  for(const [id,state,charge,refs] of damaged){
   assert.equal(await field(id,/^State$/),state);
   assert.equal(await field(id,/^Local available$/),'No');
   assert.equal(await field(id,/^Consistency$/),'unknown');
   assert.equal(await field(id,/^Historical durability$/),'unknown');
   assert.equal(await field(id,/^Captured disk sizes$/),'Unavailable');
   assert.equal(await field(id,/^Current local reservation$/),charge+' MiB');
   assert.equal(await field(id,/^Transfer references$/),String(refs));
   for(const name of ['Restore','Publish','Delete']){
    const button=row(id).getByRole('button',{name,exact:true});
    assert(await button.isDisabled());
    assert.equal(await button.locator('xpath=following-sibling::p[1]').innerText(),snapshot(after,id).actions[name.toLowerCase()].reason);
   }
  }
  assert.equal(await field(ids.released_publication,/^Current remote reservation$/),'256 MiB');
  assert(await row(ids.released_publication).getByRole('button',{name:'Restore',exact:true}).isDisabled());
  assert((await row(ids.released_publication).innerText()).includes(retained.actions.restore.reason));
  assert.equal(await field(ids.ready_snapshot,/^Local available$/),'Yes');
  assert(await row(ids.ready_snapshot).getByRole('button',{name:'Delete',exact:true}).isEnabled());
  assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),'damaged catalog overflow');
 }
 await page.setViewportSize({width:1440,height:900});
 report.manifest_damage=true;
 stage='restore_paging';
 await control('seed_restore_history');
 const operation=n=>'a'.repeat(28)+String(n).padStart(4,'0');
 const cursor=operation(2);
 const latest=base+'/snapshot-recovery?restore_page=1';
 const older=latest+'&restore_before='+cursor;
 assert.equal((await api(base+'/snapshot-recovery')).status,409);
 const first=await api(latest);
 assert.equal(first.status,200);
 assert.equal(first.value.next_restore_before,cursor);
 assert.equal(first.value.restores.length,1024);
 for(const [i,item] of first.value.restores.entries()){
  assert.equal(item.operation_id,operation(i+2));
  assert.equal(item.publication_id,ids.stale_publication);
  assert.equal(item.state,'reference_released');
  assert.equal(item.staging_reserved_mib,0);
  assert.equal(item.reference_held,false);
  assert.equal(item.actions.abort.eligible,false);
 }
 const prior=await api(older);
 assert.equal(prior.status,200);
 assert.equal(prior.value.next_restore_before,undefined);
 assert.deepEqual(prior.value.restores.map(r=>r.operation_id),[operation(1)]);
 const args=['--project',h.project_id];
 assert(cli('snapshot-recovery',args).includes('--restore-before '+cursor));
 const previous=JSON.parse(cli('snapshot-recovery',[...args,'--restore-before',cursor,'--json']));
 assert.deepEqual(previous.restores,prior.value.restores);
 assert.equal(previous.next_restore_before,undefined);
 async function loadWindow(button,path,items){
  const response=page.waitForResponse(r=>r.url()===h.origin+path);
  await page.locator('#'+button).click();
  assert.equal((await response).status(),200);
  await page.waitForFunction(count=>Array.from(document.querySelectorAll('#recovery-list strong')).filter(e=>e.textContent.startsWith('Import into ')).length===count,items.length);
  const names=await page.locator('#recovery-list strong').allTextContents();
  assert.deepEqual(names.filter(n=>n.startsWith('Import into ')),items.map(r=>'Import into '+r.machine_id));
 }
 await loadWindow('refresh-recovery',latest,first.value.restores);
 await loadWindow('recovery-older',older,prior.value.restores);
 assert(await page.locator('#recovery-older').isDisabled());
 await loadWindow('refresh-recovery',older,prior.value.restores);
 await loadWindow('recovery-latest',latest,first.value.restores);
 await loadWindow('recovery-older',older,prior.value.restores);
 report.restore_paging=true;
 stage='cli_logout';cli('logout');report.cli=true;
 stage='project_fencing';
 const switched=page.waitForResponse(r=>r.url()===h.origin+'/v1/projects/'+encodeURIComponent(h.empty_project_id)+'/snapshot-recovery?restore_page=1');
 await page.locator('#project-select').selectOption(h.empty_project_id);
 assert.equal((await switched).status(),200);
 await page.waitForFunction(()=>document.getElementById('recovery-list').textContent.includes('No snapshots'));assert(!(await page.locator('#recovery-list').textContent()).includes(ids.released_publication));
 await page.locator('#project-select').selectOption(h.project_id);await page.locator('#recovery-list li').first().waitFor();stage='membership_revocation';await control('revoke_operator');await page.locator('#refresh-recovery').click();await page.locator('#recovery-area').waitFor({state:'hidden'});assert.equal(await page.locator('#recovery-list li').count(),0);
 for(const email of [h.viewer_email,h.foreign_email]){stage=email===h.viewer_email?'viewer_access':'foreign_access';const loggedOut=page.waitForEvent('load');await page.locator('#logout').click();await loggedOut;await login(email);assert.equal((await api(base+'/snapshot-recovery')).status,403);assert.equal(await page.locator('#recovery-list li').count(),0);}
 stage='completion';await context.close();assert.equal(foreign,false);
 }catch(error){failure=failureDiagnostic(stage,error,cleanupOutcome);}finally{
 try{await finalizeAcceptance({closeBrowser:()=>browser.close(),removeOwnedState:async()=>{if(ownedCLIState)await rm(ownedCLIState,{recursive:true,force:false});},failure,cleanup:cleanupOutcome,publish:async()=>{
 report.completed=true;
 await writeFile(join(output,'result.json'),JSON.stringify(report,null,2),{mode:0o600,flag:'wx'});
 await publishCompletion(h.completion_file,report);
 console.log('Seeded control-plane desktop/mobile/API/CLI checks completed.');
 }});}catch(error){const diagnostic=error.diagnostic||failureDiagnostic('cleanup',error,cleanupOutcome);try{await writeFile(join(output,'failure.json'),JSON.stringify(diagnostic,null,2),{mode:0o600,flag:'wx'});}catch{}console.error('Snapshot recovery diagnostic: '+JSON.stringify(diagnostic));throw new Error('Recovery acceptance failed');}
 }

}
if(process.argv[1]&&import.meta.url===pathToFileURL(resolve(process.argv[1])).href)main(process.argv.slice(2)).catch(()=>{console.error('Snapshot recovery acceptance failed; no completion receipt written. Private error details suppressed.');process.exitCode=1;});
