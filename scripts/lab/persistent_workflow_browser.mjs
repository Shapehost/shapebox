#!/usr/bin/env node
// Actual dashboard acceptance adapter. No SQL, service access or existing browser adoption.
import assert from 'node:assert/strict';
import {readFile,writeFile,lstat,realpath,open,rename} from 'node:fs/promises';
import {constants} from 'node:fs';
import {dirname,resolve,isAbsolute,join} from 'node:path';
import {pathToFileURL} from 'node:url';
import {createHash,randomBytes} from 'node:crypto';
import https from 'node:https';
import {loadBrowser} from './snapshot_recovery_browser.mjs';

const id=/^[0-9a-f]{32}$/,digest=/^[0-9a-f]{64}$/;
const commonChecks=['desktop_rendered','control_input','viewer_rendered','viewer_input_refused','renewed_over_40_seconds','firefox_launched','console_clean','disconnect_closed','revocation_closed','terminal_authenticated','file_upload_download_hash','cross_project_attach_denied','cross_project_ticket_denied','package_version_visible','data_marker_visible'];
export const requiredChecks=phase=>new Set(phase==='deleted'?['lifecycle_stream_closed','deleted_machine_attach_denied','executor_owned_sessions_closed']:[...commonChecks,...(phase==='initial'?['reconnected_stream_active']:['lifecycle_stream_closed','stale_generation_refused'])]);
export async function privateFile(path,directory=false){
 assert(isAbsolute(path)&&resolve(path)===path&&await realpath(path)===path,'private absolute path required');
 const s=await lstat(path);assert(s.uid===process.getuid()&&(s.mode&0o777)===(directory?0o700:0o600)&&(directory?s.isDirectory():s.isFile()&&s.nlink===1),'private ownership/type/mode required');
 if(!directory)assert(s.size<=65536,'private JSON exceeds limit');
}
export async function readPrivate(path){await privateFile(dirname(path),true);await privateFile(path);return JSON.parse(await readFile(path,'utf8'));}
export function validateRequest(q){
 assert(q&&['initial','cold_restart','deleted'].includes(q.phase),'invalid phase');
 for(const k of ['project_id','machine_id','receipt_id','foreign_project_id','marker'])assert(id.test(q[k]),'invalid scoped identity');
 assert(q.project_id!==q.foreign_project_id&&Number.isSafeInteger(q.generation)&&q.generation>0,'invalid generation/project');
 const u=new URL(q.origin);assert(u.protocol==='https:'&&u.origin===q.origin&&!u.username&&!u.password,'exact HTTPS origin required');
 assert(digest.test(q.file_sha256)&&q.file_bytes===65536&&q.file_name==='workflow-'+q.marker&&q.data_path==='/data/workflow-'+q.marker,'file binding differs');
 assert(/^[a-z0-9][a-z0-9+.-]{0,127}$/.test(q.package)&&/^[A-Za-z0-9.+:~_-]{1,128}$/.test(q.package_version),'package binding differs');
 assert(JSON.stringify(Object.keys(q.profiles).sort())===JSON.stringify(['foreign','operator','viewer']),'profile set differs');
 const users=new Set(),states=new Set();for(const p of Object.values(q.profiles)){assert(id.test(p.user_id)&&isAbsolute(p.state_dir),'invalid profile');users.add(p.user_id);states.add(p.state_dir);}assert(users.size===3&&states.size===3,'profiles must differ');
 const expected=[...requiredChecks(q.phase)].sort();assert.deepEqual([...q.required_checks].sort(),expected,'required checks differ');
 assert(isAbsolute(q.receipt_path),'absolute receipt path required');
 return q;
}
export function immutableBinding(q){return JSON.stringify([q.origin,q.ca_file,q.project_id,q.machine_id,q.foreign_project_id,q.marker,q.data_path,q.file_name,q.file_sha256,q.file_bytes,q.package,q.package_version,...['operator','viewer','foreign'].map(r=>[r,q.profiles[r].state_dir,q.profiles[r].user_id])]);}
export function validateNext(previous,q){
 if(!previous){assert(q.phase==='initial','first phase must be initial');return;}
 assert(immutableBinding(previous)===immutableBinding(q),'workflow binding changed');
 assert(q.receipt_id!==previous.receipt_id,'receipt nonce reused');
 assert(previous.phase==='initial'?q.phase==='cold_restart'&&q.generation>previous.generation:previous.phase==='cold_restart'&&q.phase==='deleted'&&q.generation===previous.generation,'invalid phase/generation transition');
}
export function validateChecks(q,checks){assert.deepEqual(Object.keys(checks).sort(),[...requiredChecks(q.phase)].sort());assert(Object.values(checks).every(v=>v===true),'incomplete browser proof');}
const hash=b=>createHash('sha256').update(b).digest('hex');
const shell=s=>"'"+s.replaceAll("'","'\\''")+"'";

async function tlsSession(q,role){
 const p=q.profiles[role];await privateFile(p.state_dir,true);const s=await readPrivate(join(p.state_dir,'session.json'));
 assert(s.version===1&&s.origin===q.origin&&s.user_id===p.user_id&&typeof s.cookie==='string'&&s.cookie.length<4096&&Date.parse(s.expires_at)>Date.now(),'invalid current CLI session');
 await privateFile(q.ca_file);const ca=await readFile(q.ca_file);
 const data=await new Promise((done,fail)=>{
  const req=https.request(q.origin+'/v1/session',{ca,rejectUnauthorized:true,headers:{Cookie:'__Host-agents-cloud='+s.cookie},timeout:15000},res=>{const chunks=[];let size=0;res.on('data',b=>{size+=b.length;if(size>65536){req.destroy(Error('session response exceeds bound'));return;}chunks.push(b);});res.on('end',()=>{try{assert.equal(res.statusCode,200);done(JSON.parse(Buffer.concat(chunks)));}catch(e){fail(e);}});});
  req.on('timeout',()=>req.destroy(Error('TLS session timeout')));req.on('error',fail);req.end();
 });
 assert(data.user.id===p.user_id&&data.user.platform_admin===false,'unexpected administrator or identity');
 return s;
}

// Host memory admission and diagnostics. The executor container shares the
// Colima VM (about 3.8 GiB, no swap) with unrelated containers. On 18 November
// the VM's global OOM killer (not the container's 768 MiB limit) killed this
// browser: Chromium marks renderers oom_score_adj 300 and helpers 200, so they
// are the first victims whoever exhausts the VM. Inside the container
// /proc/meminfo reports the VM; the cgroup files report this container.
const MiB=1048576;
export const executorCapMiB=768,hostReserveMiB=256;
async function optional(read,path){try{return String(await read(path,'utf8'));}catch{return null;}}
export async function memorySnapshot(read=readFile){
 const [meminfo,current,peak,max,events,pressure]=await Promise.all(['/proc/meminfo','/sys/fs/cgroup/memory.current','/sys/fs/cgroup/memory.peak','/sys/fs/cgroup/memory.max','/sys/fs/cgroup/memory.events','/proc/pressure/memory'].map(p=>optional(read,p)));
 const kib=key=>{const m=meminfo&&new RegExp('^'+key+':\\s+(\\d+) kB$','m').exec(meminfo);return m?Math.floor(Number(m[1])/1024):null;};
 const bytes=v=>v!==null&&/^\d+\s*$/.test(v)?Math.floor(Number(v)/MiB):null;
 const count=key=>{const m=events&&new RegExp('^'+key+' (\\d+)$','m').exec(events);return m?Number(m[1]):null;};
 const full=pressure&&/^full avg10=([0-9.]+)/m.exec(pressure);
 return {host_available_mib:kib('MemAvailable'),host_total_mib:kib('MemTotal'),host_pressure_full_avg10:full?Number(full[1]):null,container_current_mib:bytes(current),container_peak_mib:bytes(peak),container_max_mib:bytes(max),container_oom:count('oom'),container_oom_kill:count('oom_kill')};
}
// The VM must be able to fund this container up to its own cap and still keep
// a reserve for its kernel, dockerd and the other containers. Unreadable
// /proc/meminfo refuses: the M3 executor always runs on Linux, so a missing
// measurement is never treated as headroom.
export function memoryAdmission(s){
 if(!Number.isSafeInteger(s?.host_available_mib))return {checked:false,admitted:false};
 const cap=Number.isSafeInteger(s.container_max_mib)?s.container_max_mib:executorCapMiB;
 const required=Math.max(0,cap-(s.container_current_mib??0))+hostReserveMiB;
 return {checked:true,admitted:s.host_available_mib>=required,required_mib:required,available_mib:s.host_available_mib};
}
export function failureClassification(error,crashes=0){
 if(error?.code==='HOST_MEMORY_UNAVAILABLE')return 'host_memory_unavailable';
 if(crashes>0)return 'browser_process_killed';
 return error?.name==='TimeoutError'?'browser_timeout':'browser_check_failed';
}
// Replaced on each update and never followed through a symlink. The adapter
// keeps its stage in memory, so this file is what survives a SIGKILL.
async function replacePrivate(path,value){
 const temporary=path+'.tmp';const f=await open(temporary,constants.O_WRONLY|constants.O_CREAT|constants.O_TRUNC|constants.O_NOFOLLOW,0o600);
 try{await f.writeFile(JSON.stringify(value));}finally{await f.close();}
 await rename(temporary,path);
}
// A native upgrade request records actual authorization rejection; a socket
// error alone could be a network failure. Node trusts only the supplied CA
// (as the session preflight does): Playwright's context.request is Node-side
// and ignores the browser's NSS trust, so it cannot reach a private-CA origin.
// The ticket never enters a URL or log.
export async function upgradeStatus(q,cookie,path){
 await privateFile(q.ca_file);const ca=await readFile(q.ca_file);
 return new Promise((done,fail)=>{
  const req=https.request(q.origin+path,{ca,rejectUnauthorized:true,agent:false,timeout:15000,headers:{Cookie:'__Host-agents-cloud='+cookie,Origin:q.origin,Connection:'Upgrade',Upgrade:'websocket','Sec-WebSocket-Key':randomBytes(16).toString('base64'),'Sec-WebSocket-Version':'13','Sec-WebSocket-Protocol':'agents-cloud-desktop-v1'}},res=>{res.resume();done(res.statusCode);});
  req.on('upgrade',(res,socket)=>{socket.destroy();done(res.statusCode);});req.on('timeout',()=>req.destroy(Error('upgrade probe timeout')));req.on('error',fail);req.end();
 });
}

// Observe actual transport closure; do not change dashboard/controller state.
export function socketObserver(){
 const Native=window.WebSocket;window.__workflowSockets=[];
 // Return a native instance, not a subclass: noVNC validates own/immediate
 // prototype channel properties. Observation must not change that contract.
 window.WebSocket=new Proxy(Native,{construct(target,args){
  const socket=new target(...args);const record={socket,url:String(args[0]),protocol:args[1],clientClose:false,closed:false,opened:false,messages:0};window.__workflowSockets.push(record);
  socket.addEventListener('open',()=>{record.opened=true;record.openedAt=Date.now();});socket.addEventListener('message',()=>record.messages++);socket.addEventListener('close',e=>{record.closed=true;record.closedAt=Date.now();record.closeCode=e.code;});
  const close=socket.close.bind(socket);socket.close=(...values)=>{if(!record.closed)record.clientClose=true;return close(...values);};return socket;
 }});
}


// Dashboard file panel contract (internal/httpapi/file_stream_ui.js `names` and
// changed(); file_stream_controller.js start()/transfer()). A fresh Upload or
// Download that the controller verified (upload: /commit receipt `committed`;
// download: content hash plus /release receipt) ends in phase `complete`, shown
// as "Transfer verified.". "Upload committed." is only how Check status renders
// a `committed` record via recover(); the fresh upload path never shows it.
export const fileTransferSignals=Object.freeze({
 success:'Transfer verified.',
 idle:'Choose a file to upload, or enter a workspace filename to download.',
 inProgress:Object.freeze(['Preparing transfer\u2026','Uploading\u2026','Downloading and verifying\u2026','Download verified. Choose Save verified file.']),
});
export const transferTimeoutMs=120000,transferPollMs=250;
// Self-contained: Playwright serializes it into the page.
export function readTransferState(){const e=id=>document.getElementById(id);return {status:e('file-transfer-status').textContent,id:e('file-transfer-id').textContent,upload_disabled:e('file-transfer-upload').disabled,cancel_disabled:e('file-transfer-cancel').disabled,retry_disabled:e('file-transfer-retry').disabled,save_disabled:e('file-transfer-save').disabled};}
// FileStreamUI.changed() writes status, transfer id and every button state in
// one synchronous call, so a settled state is never observed half-written.
// Success requires the exact success text, a transfer id different from the one
// shown before the click (this transfer, not a stale earlier one) and the
// button states changed() sets only for a terminal `complete`: inputs enabled,
// Cancel/Retry disabled, and Save enabled exactly when a verified download is
// held. Any other settled text (needs_attention, released, canceled, input
// refusal, "Upload committed.", unknown phase) is failure.
export function transferOutcome(s,previousId,action){
 assert(['put','get'].includes(action),'invalid transfer action');
 if(fileTransferSignals.inProgress.includes(s.status))return 'pending';
 if(s.id===previousId&&[fileTransferSignals.success,fileTransferSignals.idle].includes(s.status))return 'pending';
 if(s.status!==fileTransferSignals.success)return 'failure';
 const settled=/^Transfer [0-9a-f]{32}$/.test(s.id)&&s.id!==previousId&&s.upload_disabled===false&&s.cancel_disabled===true&&s.retry_disabled===true&&s.save_disabled===(action==='put');
 return settled?'success':'failure';
}

export class BrowserAdapter{
 constructor(loader=loadBrowser,memory=memorySnapshot){this.loader=loader;this.memory=memory;this.browser=null;this.contexts={};this.pages={};this.previous=null;this.probe=null;this.failures=0;this.crashes=0;this.run=null;this.ticker=null;this.writing=Promise.resolve();this._stage='initializing';this.negative=false;this.keepalive=null;this.closed=false;}
 get stage(){return this._stage;}
 set stage(value){this._stage=value;this.report();}
 // Stage, elapsed time and memory go to <phase>-browser-progress.json on every
 // stage change and every 5 s. Diagnostic only: a write error never fails a phase.
 report(){const run=this.run;if(!run)return;const stage=this._stage;this.writing=this.writing.then(async()=>replacePrivate(run.path,{version:1,phase:run.phase,receipt_id:run.receipt_id,stage,elapsed_ms:Date.now()-run.started,renderer_crashes:this.crashes,admission:run.admission,memory:await this.memory()})).catch(()=>{});return this.writing;}
 watch(page){page.on('crash',()=>{this.crashes++;this.report();});}
 async api(page,path,method='GET',body){return page.evaluate(async({path,method,body})=>{const headers={};if(method!=='GET'){const s=await fetch('/v1/session',{credentials:'same-origin'});if(s.status!==200)return {status:s.status};const v=await s.json();headers['X-CSRF-Token']=v.csrf;headers['Content-Type']='application/json';}const r=await fetch(path,{method,headers,credentials:'same-origin',body:body===undefined?undefined:JSON.stringify(body)});let data=null;try{data=await r.json();}catch{}return {status:r.status,data};},{path,method,body});}
 async setup(q){
  const sessions={};for(const role of ['operator','viewer','foreign'])sessions[role]=await tlsSession(q,role);
  const {chromium}=await this.loader(process.env.AGENTS_CLOUD_PLAYWRIGHT_MODULE);
  // Uses normal browser trust. Never --ignore-certificate-errors or ignoreHTTPSErrors.
  this.browser=await chromium.launch({headless:true});this.browser.on('disconnected',()=>{if(!this.closed){this.crashes++;this.report();}});
  for(const role of ['operator','viewer','foreign']){
   const context=await this.browser.newContext({viewport:{width:1440,height:1000},acceptDownloads:true,ignoreHTTPSErrors:false});this.contexts[role]=context;
   await context.addCookies([{name:'__Host-agents-cloud',value:sessions[role].cookie,url:q.origin,secure:true,httpOnly:true,sameSite:'Strict'}]);
   await context.addInitScript(socketObserver);const page=await context.newPage();page.setDefaultTimeout(20000);this.pages[role]=page;this.watch(page);
   page.on('pageerror',()=>{if(!this.negative)this.failures++;});page.on('console',m=>{if(m.type()==='error'&&!this.negative)this.failures++;});
   await page.goto(q.origin);await page.locator('#workspace').waitFor({state:'visible'});
   const session=await this.api(page,'/v1/session');assert(session.status===200&&session.data.user.id===q.profiles[role].user_id&&!session.data.user.platform_admin,'browser session identity differs');
   const projects=await this.api(page,'/v1/projects');assert.equal(projects.status,200);const member=projects.data.projects.find(p=>p.id===q.project_id);
   if(role==='foreign')assert(!member&&projects.data.projects.some(p=>p.id===q.foreign_project_id),'foreign membership differs');else assert(member?.role===role,'project role differs');
  }
 }
 // selectOption always dispatches `change`, so selectProject() clears the list
 // and the row below comes from a fresh inventory. The row is also bound to the
 // request generation (renderMachines' "Generation" <dt>/<dd> pair), so a click
 // never opens a panel for an earlier machine generation, for example a viewer
 // page that survives a cold restart. Locators re-resolve at each click, and the
 // dashboard's bounded polling re-renders the row once inventory advances.
 async select(page,q){await page.locator('#project-select').selectOption(q.project_id);await this.row(page,q).waitFor();}
 row(page,q){assert(Number.isSafeInteger(q.generation)&&q.generation>0,'invalid row generation');return page.locator('#machine-list > li').filter({has:page.locator('strong',{hasText:q.machine_id})}).filter({has:page.locator('dt:text-is("Generation") + dd',{hasText:new RegExp('^'+q.generation+'$')})});}
 async terminal(page,q){await this.row(page,q).getByRole('button',{name:'Terminal',exact:true}).click();await page.locator('#terminal-new').click();await page.waitForFunction(()=>document.querySelector('#terminal-status').textContent.startsWith('Connected.'));}
 async command(page,command){
  const nonce=randomBytes(12).toString('hex');const expected='WF_DONE_'+nonce;
  const script='set -eu; '+command+"; printf '\\n%s%s\\n' 'WF_DONE_' "+shell(nonce);
  const textarea=page.locator('#terminal-screen .xterm-helper-textarea');await textarea.focus();await page.keyboard.type('sh -c '+shell(script),{delay:1});await page.keyboard.press('Enter');
  await page.waitForFunction(text=>document.querySelector('#terminal-screen').textContent.includes(text),expected);
 }
 async currentDesktop(page){return page.evaluate(()=>{const r=[...window.__workflowSockets].reverse().find(x=>x.url.includes('/desktops/')&&x.opened&&!x.closed);if(!r)return null;return {index:window.__workflowSockets.indexOf(r),url:r.url,openedAt:r.openedAt,messages:r.messages};});}
 async connectDesktop(page,q,mode){await this.row(page,q).getByRole('button',{name:mode==='view'?'View desktop':'Control desktop',exact:true}).click();await page.locator('#desktop-connect').click();await page.waitForFunction(()=>document.querySelector('#desktop-status').textContent.startsWith('Connected'));await page.locator('#desktop-screen canvas').waitFor();const c=await this.currentDesktop(page);assert(c&&c.messages>0,'desktop has no real framebuffer stream');return c;}
 async closedSocket(page,index,unsolicited=false,notBefore=0){await page.waitForFunction(({index,unsolicited,notBefore})=>{const r=window.__workflowSockets[index];return r?.closed&&r.closedAt>=notBefore&&(!unsolicited||!r.clientClose);},{index,unsolicited,notBefore},{timeout:20000});}
 async terminalPersistence(page,q,checks){
  this.stage='terminal_persistence';await this.terminal(page,q);checks.terminal_authenticated=true;
  await this.command(page,'test "$(dpkg-query -W -f=\'${Version}\' '+shell(q.package)+')" = '+shell(q.package_version)+'; dpkg-query -W '+shell(q.package));checks.package_version_visible=true;
  await this.command(page,'test "$(cat '+shell(q.data_path)+')" = '+shell(q.marker)+'; cat '+shell(q.data_path));checks.data_marker_visible=true;
 }
 // Waits for the dashboard file panel to settle one transfer started by this
 // adapter. Polls actual DOM state; success is never inferred from a timeout.
 async transferSettled(page,previousId,action,timeout=transferTimeoutMs){
  const deadline=Date.now()+timeout;
  for(;;){
   const s=await page.evaluate(readTransferState);const outcome=transferOutcome(s,previousId,action);
   if(outcome==='success')return s;
   if(outcome==='failure')throw Error('dashboard file transfer did not verify');
   if(Date.now()>=deadline){const e=Error('dashboard file transfer timeout');e.name='TimeoutError';throw e;}
   await new Promise(done=>setTimeout(done,transferPollMs));
  }
 }
 async transfer(page,action,name,payload){
  const before=await page.evaluate(readTransferState);
  await page.locator('#file-transfer-name').fill(name);if(payload)await page.locator('#file-transfer-input').setInputFiles(payload);
  await page.locator(action==='put'?'#file-transfer-upload':'#file-transfer-download').click();
  return this.transferSettled(page,before.id,action);
 }
 async files(page,q,checks){
  this.stage='file_browser';await this.row(page,q).getByRole('button',{name:'Workspace files',exact:true}).click();await page.locator('#file-transfer-panel').waitFor({state:'visible'});
  const download=async(name,expected)=>{await this.transfer(page,'get',name);const pending=page.waitForEvent('download');await page.locator('#file-transfer-save').click();const file=await pending;assert.equal(await file.failure(),null);const bytes=await readFile(await file.path());assert.equal(hash(bytes),expected);};
  await download(q.file_name,q.file_sha256);
  const bytes=randomBytes(65536),name='browser-'+q.receipt_id;
  await this.transfer(page,'put',name,{name:'payload.bin',mimeType:'application/octet-stream',buffer:bytes});await download(name,hash(bytes));checks.file_upload_download_hash=true;
 }
 async desktops(q,checks){
  const page=this.pages.operator,viewer=this.pages.viewer;this.stage='desktop_control';
  let control=await this.connectDesktop(page,q,'control');checks.desktop_rendered=true;
  const canvas=page.locator('#desktop-screen canvas');await canvas.click();await page.keyboard.press('Alt+F2');await page.keyboard.type('xfce4-terminal --disable-server',{delay:30});await page.keyboard.press('Enter');await page.waitForTimeout(2000);
  const marker='/tmp/workflow-control-'+q.receipt_id;
  await page.keyboard.type('printf %s '+shell(q.receipt_id)+' > '+shell(marker),{delay:5});await page.keyboard.press('Enter');
  await this.command(page,'test "$(cat '+shell(marker)+')" = '+shell(q.receipt_id));checks.control_input=true;
  await canvas.click();await page.keyboard.press('Alt+F2');await page.keyboard.type('firefox about:blank',{delay:30});await page.keyboard.press('Enter');await page.waitForTimeout(3000);
  await this.command(page,'found=0; for p in /proc/[0-9]*; do test -r "$p/cmdline" || continue; tr "\\000" " " < "$p/cmdline" | grep -q -- -contentproc || continue; grep -q "^Uid:[[:space:]]*1000[[:space:]]" "$p/status" || continue; grep -q "^Seccomp:[[:space:]]*2$" "$p/status" || continue; found=1; done; test "$found" = 1');checks.firefox_launched=true;
  this.stage='desktop_renewal';const started=Date.now();while(Date.now()-started<41000){await page.evaluate(index=>{const r=window.__workflowSockets[index];if(r.closed)throw Error('desktop closed');r.socket.send(new Uint8Array([3,1,0,0,0,0,0,1,0,1]));},control.index);await page.waitForTimeout(5000);}
  assert(await this.currentDesktop(page));checks.renewed_over_40_seconds=true;
  await page.locator('#desktop-disconnect').click();await this.closedSocket(page,control.index);checks.disconnect_closed=true;await page.locator('#desktop-connect').click();await page.waitForFunction(()=>document.querySelector('#desktop-status').textContent.startsWith('Connected'));const reconnected=await this.currentDesktop(page);assert(reconnected&&reconnected.url===control.url&&reconnected.index!==control.index);if(q.phase==='initial')checks.reconnected_stream_active=true;control=reconnected;
  this.stage='viewer_gateway_refusal';await this.select(viewer,q);const view=await this.connectDesktop(viewer,q,'view');checks.viewer_rendered=true;
  this.negative=true;try{await viewer.evaluate(index=>window.__workflowSockets[index].socket.send(new Uint8Array([4,1,0,0,0,0,0,65])),view.index);await this.closedSocket(viewer,view.index,true);assert(await this.currentDesktop(page));checks.viewer_input_refused=true;}finally{this.negative=false;}
  this.stage='desktop_revocation';const path=new URL(control.url).pathname.replace(/\/attach$/,'');const revoked=await this.api(page,path,'DELETE',{});assert.equal(revoked.status,200);await this.closedSocket(page,control.index,true);checks.revocation_closed=true;
 }
 async crossProject(q,checks){
  this.stage='cross_project';const op=this.pages.operator,foreign=this.pages.foreign;
  const base='/v1/projects/'+q.project_id+'/machines/'+q.machine_id+'/desktops';const created=await this.api(op,base,'POST',{key:q.receipt_id,mode:'control'});assert.equal(created.status,202);const path=base+'/'+created.data.desktop.id;
  const issued=await this.api(op,path+'/tickets','POST',{});assert.equal(issued.status,201);assert(typeof issued.data.ticket==='string'&&issued.data.ticket);
  this.negative=true;try{
   const denied=await this.api(foreign,path);assert.equal(denied.status,403);
   const foreignSession=await tlsSession(q,'foreign');assert.equal(await upgradeStatus(q,foreignSession.cookie,path+'/attach'),403);checks.cross_project_attach_denied=true;
   const attempt=await foreign.evaluate(({path,ticket})=>new Promise((done,fail)=>{let opened=false;const socket=new WebSocket('wss://'+location.host+path+'/attach','agents-cloud-desktop-v1');const timer=setTimeout(()=>{socket.close();fail(Error('foreign socket timeout'));},5000);socket.onopen=()=>{opened=true;socket.send(JSON.stringify({ticket}));};socket.onmessage=()=>{clearTimeout(timer);socket.close();fail(Error('foreign stream admitted'));};socket.onerror=()=>{};socket.onclose=()=>{clearTimeout(timer);done({closed:true,opened});};}),{path,ticket:issued.data.ticket});assert(attempt.closed);checks.cross_project_ticket_denied=true;
  }finally{this.negative=false;await this.api(op,path,'DELETE',{});}
 }
 async startProbe(q){
  // Independent normal-API RFB session remains open while the outer runner stops
  // the VM. Unlike a dashboard panel, it cannot self-close on inventory polling.
  const page=await this.contexts.operator.newPage();page.setDefaultTimeout(20000);this.watch(page);await page.goto(q.origin);
  const base='/v1/projects/'+q.project_id+'/machines/'+q.machine_id+'/desktops';const c=await this.api(page,base,'POST',{key:randomBytes(16).toString('hex'),mode:'control'});assert.equal(c.status,202);const path=base+'/'+c.data.desktop.id;const t=await this.api(page,path+'/tickets','POST',{});assert.equal(t.status,201);
  await page.evaluate(async({path,ticket})=>{const {default:RFB}=await import('/vendor/novnc/core/rfb.js');const target=document.createElement('div');document.body.append(target);const socket=new WebSocket('wss://'+location.host+path+'/attach','agents-cloud-desktop-v1');socket.binaryType='arraybuffer';await new Promise((done,fail)=>{socket.onopen=()=>{socket.send(JSON.stringify({ticket}));const rfb=new RFB(target,socket,{shared:true});window.__workflowProbe=rfb;rfb.addEventListener('connect',done);rfb.addEventListener('securityfailure',()=>fail(Error('RFB refused')));};socket.onerror=()=>fail(Error('RFB socket failed'));setTimeout(()=>fail(Error('RFB deadline')),15000);});},{path,ticket:t.data.ticket});
  const socket=await this.currentDesktop(page);assert(socket);this.probe={page,path,index:socket.index,generation:q.generation};
  this.keepalive=setInterval(()=>{page.evaluate(index=>{const r=window.__workflowSockets[index];if(r&&!r.closed)r.socket.send(new Uint8Array([3,1,0,0,0,0,0,1,0,1]));},socket.index).catch(()=>{});},10000);
 }
 async beforeLifecycle(action,nonce){
  assert(['stop','delete'].includes(action)&&id.test(nonce),'invalid lifecycle barrier');
  assert(this.previous?.phase===(action==='stop'?'initial':'cold_restart')&&this.probe&&!this.pendingLifecycle,'out-of-order lifecycle barrier');
  const alive=await this.probe.page.evaluate(index=>{const r=window.__workflowSockets[index];return r?.opened&&!r.closed&&r.socket.readyState===WebSocket.OPEN;},this.probe.index);assert(alive,'original lifecycle stream already closed');
  const q=this.previous;const inventory=await this.api(this.probe.page,'/v1/projects/'+q.project_id+'/machines');assert.equal(inventory.status,200);const machine=inventory.data.machines.find(m=>m.id===q.machine_id);assert(machine?.runtime_current===true&&machine.observed_state==='running'&&machine.generation===q.generation,'lifecycle source is not current running');
  // Timestamp is sampled in the same browser clock as the socket close event.
  const at=await this.probe.page.evaluate(index=>{const r=window.__workflowSockets[index];if(r.closed||r.socket.readyState!==WebSocket.OPEN)throw Error('stream closed during barrier');return Date.now();},this.probe.index);
  this.pendingLifecycle={action,at,generation:q.generation};return {receipt_id:nonce,completed:true};
 }
 async previousClosed(q,checks){
  assert(this.probe&&this.probe.generation===(q.phase==='cold_restart'?this.previous.generation:q.generation),'missing original lifecycle probe');
  assert(this.pendingLifecycle?.action===(q.phase==='cold_restart'?'stop':'delete')&&this.pendingLifecycle.generation===this.probe.generation,'missing live-before-mutation barrier');
  await this.closedSocket(this.probe.page,this.probe.index,true,this.pendingLifecycle.at);checks.lifecycle_stream_closed=true;
  this.negative=true;try{const t=await this.api(this.probe.page,this.probe.path+'/tickets','POST',{});assert([403,409].includes(t.status),'old desktop ticket accepted');if(q.phase==='cold_restart')checks.stale_generation_refused=true;else checks.deleted_machine_attach_denied=true;}finally{this.negative=false;}
  clearInterval(this.keepalive);this.keepalive=null;await this.probe.page.close();this.probe=null;this.pendingLifecycle=null;
 }
 async phase(requestPath,nonce){
  await privateFile(dirname(requestPath),true);const q=validateRequest(await readPrivate(requestPath));assert(q.receipt_id===nonce,'transport nonce differs');assert(dirname(q.receipt_path)===dirname(requestPath),'receipt escapes private run');validateNext(this.previous,q);const checks={};
  this.run={phase:q.phase,receipt_id:q.receipt_id,started:Date.now(),path:join(dirname(requestPath),q.phase+'-browser-progress.json'),admission:null};
  this.ticker=setInterval(()=>this.report(),5000);this.ticker.unref?.();
  try{
   // Deletion only closes resources, so it is never refused for memory.
   if(q.phase!=='deleted'){this.stage='memory_admission';const admission=memoryAdmission(await this.memory());this.run.admission=admission;if(!admission.admitted){const e=Error('host memory unavailable');e.code='HOST_MEMORY_UNAVAILABLE';throw e;}}
   this.stage='browser_setup';if(!this.browser)await this.setup(q);
   if(q.phase!=='initial'){this.stage='lifecycle_closure';await this.previousClosed(q,checks);}
   if(q.phase==='deleted'){await this.close();checks.executor_owned_sessions_closed=true;}
   else{
    this.stage='machine_row';await this.select(this.pages.operator,q);
    await this.terminalPersistence(this.pages.operator,q,checks);await this.files(this.pages.operator,q,checks);await this.desktops(q,checks);await this.crossProject(q,checks);
    assert.equal(this.failures,0,'unexpected browser console/page failure');checks.console_clean=true;
    this.stage='lifecycle_probe';await this.startProbe(q);
    const png=await this.pages.operator.screenshot();const image=join(dirname(requestPath),q.phase+'-browser.png');await writeFile(image,png,{flag:'wx',mode:0o600});
    await writeFile(join(dirname(requestPath),q.phase+'-browser-evidence.json'),JSON.stringify({version:1,phase:q.phase,receipt_id:q.receipt_id,project_id:q.project_id,machine_id:q.machine_id,generation:q.generation,screenshot_sha256:hash(png),browser_version:this.browser.version(),tls:'normal browser trust plus supplied-CA session preflight',cross_project_ticket_boundary:'foreign authorization refused before ticket consumption',checks}),{flag:'wx',mode:0o600});
   }
   // A renderer crash or browser disconnect anywhere in the phase fails it, even
   // when every named check already passed on another page.
   assert.equal(this.crashes,0,'browser process killed');validateChecks(q,checks);const receipt={project_id:q.project_id,machine_id:q.machine_id,generation:q.generation,phase:q.phase,receipt_id:q.receipt_id,checks};const f=await open(q.receipt_path,'wx',0o600);try{await f.writeFile(JSON.stringify(receipt));await f.sync();}finally{await f.close();}
   this.previous=q;this.stage='completed';return {receipt_id:nonce,completed:true};
  }catch(error){
   // Record before closing: closing a browser under memory pressure can stall
   // until the process is killed, which previously left no record at all.
   const stage=this._stage,memory=await this.memory().catch(()=>null);const f=join(dirname(requestPath),q.phase+'-browser-failure.json');
   try{await writeFile(f,JSON.stringify({completed:false,stage,classification:failureClassification(error,this.crashes),receipt_id:nonce,renderer_crashes:this.crashes,memory}),{flag:'wx',mode:0o600});}
   finally{this.stage='failed';await this.close().catch(()=>{});}
   throw Error('browser acceptance failed');
  }finally{clearInterval(this.ticker);this.ticker=null;await this.writing;this.run=null;}
 }
 async close(){if(this.closed)return;this.closed=true;clearInterval(this.ticker);this.ticker=null;clearInterval(this.keepalive);this.keepalive=null;if(this.browser){await this.browser.close();this.browser=null;}this.probe=null;}
}

export async function serve(input=process.stdin,output=process.stdout,adapter=new BrowserAdapter()){
 let buffer=Buffer.alloc(0),frames=0;
 const deadline=setTimeout(()=>{adapter.close().finally(()=>process.exit(1));},3600000);deadline.unref();
 try{
  for await(const chunk of input){buffer=Buffer.concat([buffer,chunk]);assert(buffer.length<=4096,'command frame exceeds bound');const split=buffer.indexOf(10);if(split<0)continue;assert(split===buffer.length-1,'multiple or trailing commands not allowed');const frame=JSON.parse(buffer.subarray(0,split).toString());buffer=Buffer.alloc(0);const barrier=Object.hasOwn(frame,'barrier');assert.deepEqual(Object.keys(frame).sort(),barrier?['barrier','receipt_id']:['receipt_id','request']);assert(id.test(frame.receipt_id)&&++frames<=5&&(barrier?['stop','delete'].includes(frame.barrier):isAbsolute(frame.request)),'invalid command frame');const answer=barrier?await adapter.beforeLifecycle(frame.barrier,frame.receipt_id):await adapter.phase(frame.request,frame.receipt_id);output.write(JSON.stringify(answer)+'\n');}
  assert(buffer.length===0,'truncated command frame');
 }finally{clearTimeout(deadline);await adapter.close();}
}
if(process.argv[1]&&import.meta.url===pathToFileURL(resolve(process.argv[1])).href){
 if(process.argv.length!==3||process.argv[2]!=='--serve'){process.stderr.write('Use --serve with the version 2 persistent workflow runner.\n');process.exitCode=1;}
 else serve().catch(()=>{process.stderr.write('Browser acceptance failed; inspect the private phase result.\n');process.exitCode=1;});
}
