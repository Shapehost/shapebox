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
const commonChecks=['desktop_rendered','control_input','viewer_rendered','viewer_input_refused','renewed_over_40_seconds','firefox_launched','console_clean','disconnect_closed','revocation_closed','terminal_authenticated','file_upload_download_hash','cross_project_attach_denied','cross_project_ticket_denied','cross_project_terminal_ticket_denied','cross_project_terminal_attach_denied','package_version_visible','data_marker_visible'];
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
  const req=https.request(q.origin+'/v1/session',{ca,rejectUnauthorized:true,headers:{Cookie:'__Host-shapebox='+s.cookie},timeout:15000},res=>{const chunks=[];let size=0;res.on('data',b=>{size+=b.length;if(size>65536){req.destroy(Error('session response exceeds bound'));return;}chunks.push(b);});res.on('end',()=>{try{assert.equal(res.statusCode,200);done(JSON.parse(Buffer.concat(chunks)));}catch(e){fail(e);}});});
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
 if(crashes>0||error?.code==='BROWSER_PROCESS_KILLED')return 'browser_process_killed';
 if(error?.code==='DESKTOP_CONTROL_UNOBSERVED')return 'desktop_control_unobserved';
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
export async function requireDeniedUpgrade(q,cookie,path,route){
 assert(['terminal','desktop'].includes(route));
 const protocol='shapebox-'+route+'-v1';
 await privateFile(q.ca_file);const ca=await readFile(q.ca_file);
 return new Promise((done,fail)=>{
  const req=https.request(q.origin+path,{ca,rejectUnauthorized:true,agent:false,timeout:15000,headers:{Cookie:'__Host-shapebox='+cookie,Origin:q.origin,Connection:'Upgrade',Upgrade:'websocket','Sec-WebSocket-Key':randomBytes(16).toString('base64'),'Sec-WebSocket-Version':'13','Sec-WebSocket-Protocol':protocol}},res=>{
   // Match the gateway's exact failure body. Origin checks and missing
   // credentials must never count as a project authorization decision.
   const expected=JSON.stringify({error:route+'_denied'});
   let body='';
   res.on('error',fail);
   res.on('data',chunk=>{body+=chunk;if(body.length>256)res.destroy(Error('oversized upgrade failure'));});
   res.on('end',()=>{
    if(res.statusCode===403&&body.trim()===expected)done();
    else fail(Error('missing '+route+' authorization denial'));
   });
  });
  req.on('upgrade',(res,socket)=>{socket.destroy();fail(Error('unexpected WebSocket upgrade'));});req.on('timeout',()=>req.destroy(Error('upgrade probe timeout')));req.on('error',fail);req.end();
 });
}

export function liveTerminalPath(q,sockets){
 const live=sockets.filter(s=>s.protocol==='shapebox-terminal-v1'&&s.opened&&!s.closed&&s.messages>0);
 assert.equal(live.length,1,'expected one active dashboard terminal');
 const prefix='/v1/projects/'+q.project_id+'/machines/'+q.machine_id+'/terminals/';
 const url=live[0].url;
 const terminal=url.split('/').at(-2);
 assert(id.test(terminal)&&url==='wss://'+new URL(q.origin).host+prefix+terminal+'/attach','unexpected terminal attachment');
 return prefix+terminal;
}

// Count keydowns by the dashboard surface that receives them (capture phase, so
// before xterm or noVNC can stop them). Desktop input is accepted only when none
// of its keystrokes reached the dashboard terminal: a keystroke there would run
// the desktop line in the dashboard shell and fake the control marker.
export function keyObserver(){
 const keys={terminal:0,desktop:0,other:0};window.__workflowKeys=keys;
 window.addEventListener('keydown',e=>{const t=e.target;const where=t?.closest?.('#terminal-screen')?'terminal':t?.closest?.('#desktop-screen')?'desktop':'other';keys[where]++;},true);
}
// Observe actual transport closure; do not change dashboard/controller state.
export function socketObserver(){
 const Native=window.WebSocket;window.__workflowSockets=[];
 // Return a native instance, not a subclass: noVNC validates own/immediate
 // prototype channel properties. Observation must not change that contract.
 window.WebSocket=new Proxy(Native,{construct(target,args){
  const socket=new target(...args);const record={socket,url:String(args[0]),protocol:args[1],clientClose:false,closed:false,opened:false,messages:0};window.__workflowSockets.push(record);
  socket.addEventListener('open',()=>{record.opened=true;record.openedAt=Date.now();});socket.addEventListener('message',()=>record.messages++);socket.addEventListener('close',e=>{record.closed=true;record.closedAt=Date.now();record.closeCode=e.code;
   // Retain only the fixed gateway outcomes, never arbitrary peer text.
   record.relayEnded=e.code===4003&&e.reason==='relay_ended';
   record.revoked=e.code===4403&&e.reason==='revoked';});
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

// Desktop control readiness. The desktop image (build-desktop-rootfs.sh) has no
// xfce4-appfinder, so Xfce's default Alt+F2 binding opens nothing there; typing
// after a fixed wait sent the control marker nowhere (M3 rerun 4). A terminal is
// opened through a path the image has, the adapter waits for its window to
// appear in the framebuffer and settle, clicks inside it and only then types.
// Success still requires the dashboard terminal to read the exact marker back.
// The 1280x800 dock point is the Terminal Emulator launcher of the default Xfce
// panel (evidence/m3-desktop-integration/desktop-r7-initial.png).
export const launchStrategies=Object.freeze(['ctrl_alt_t','dock_terminal','alt_f2']);
export const dockTerminal=Object.freeze({width:1280,height:800,point:Object.freeze([568,776])});
export const desktopTiming=Object.freeze({idleMs:1200,sampleMs:200,launcherMs:6000,windowMs:25000,markerMs:12000,probeGapMs:1000,firefoxMs:60000,firefoxGapMs:2000,captureMs:4000,releaseSettleMs:4000,attachRetryMs:5000,ticketTtlMs:30000});
// 64x40 cells (20x20 px at 1280x800). A window is a connected changed region of
// at least 8% of the cells (an 80x24 xfce4-terminal is about 40%); the collapsed
// launcher needs 1%. Settled: at most 2% of the region's cells change between
// two consecutive pairs of samples. The idle baseline is retaken (at most 5
// rounds) while over 10% of the cells change, e.g. during the first full frame.
export const frameGrid=Object.freeze({cols:64,rows:40,cellDelta:24,windowFraction:0.08,launcherFraction:0.01,stableFraction:0.02,stableSamples:2,idleNoiseFraction:0.1,idleRounds:5});
const desktopStages=new Set(['desktop_control','desktop_renewal','viewer_gateway_refusal','desktop_revocation']);
// Self-contained: Playwright serializes it into the page. Reads the noVNC canvas
// (same-origin, never tainted) downscaled to the grid.
export function frameSignature({cols,rows}){const c=document.querySelector('#desktop-screen canvas');if(!c||!c.width||!c.height)return null;const o=document.createElement('canvas');o.width=cols;o.height=rows;const x=o.getContext('2d',{willReadFrequently:true});x.imageSmoothingEnabled=true;x.imageSmoothingQuality='high';x.drawImage(c,0,0,cols,rows);const d=x.getImageData(0,0,cols,rows).data,cells=[];for(let i=0;i<cols*rows;i++)cells.push(d[4*i],d[4*i+1],d[4*i+2]);return {width:c.width,height:c.height,cols,rows,cells};}
export function changedCells(a,b,mask=null,delta=frameGrid.cellDelta){
 assert(a&&b&&a.cols===b.cols&&a.rows===b.rows&&a.width===b.width&&a.height===b.height&&a.cells.length===3*a.cols*a.rows&&b.cells.length===a.cells.length,'desktop framebuffer geometry changed');
 const out=new Uint8Array(a.cols*a.rows);
 for(let i=0;i<out.length;i++){if(mask?.[i])continue;const j=3*i;if(Math.abs(a.cells[j]-b.cells[j])+Math.abs(a.cells[j+1]-b.cells[j+1])+Math.abs(a.cells[j+2]-b.cells[j+2])>delta)out[i]=1;}
 return out;
}
// Cells that change while nothing is driven (clock, cursor, animation) are noise,
// dilated by one cell because downscaling blurs a changing area into its neighbours.
export function noiseMask(samples){
 const {cols,rows}=samples[0],raw=new Uint8Array(cols*rows),mask=new Uint8Array(cols*rows);
 for(let i=1;i<samples.length;i++){const c=changedCells(samples[i-1],samples[i]);for(let j=0;j<raw.length;j++)raw[j]|=c[j];}
 for(let j=0;j<raw.length;j++){if(!raw[j])continue;const x=j%cols,y=(j-x)/cols;for(let dy=-1;dy<=1;dy++)for(let dx=-1;dx<=1;dx++){const nx=x+dx,ny=y+dy;if(nx>=0&&ny>=0&&nx<cols&&ny<rows)mask[ny*cols+nx]=1;}}
 return mask;
}
// Largest 4-connected changed region, in grid cells.
export function largestRegion(changed,cols,rows){
 const seen=new Uint8Array(changed.length);let best=null;
 for(let start=0;start<changed.length;start++){
  if(!changed[start]||seen[start])continue;const stack=[start];seen[start]=1;const r={cells:0,x0:cols,y0:rows,x1:-1,y1:-1};
  while(stack.length){const i=stack.pop(),x=i%cols,y=(i-x)/cols;r.cells++;r.x0=Math.min(r.x0,x);r.y0=Math.min(r.y0,y);r.x1=Math.max(r.x1,x);r.y1=Math.max(r.y1,y);
   for(const [nx,ny] of [[x-1,y],[x+1,y],[x,y-1],[x,y+1]]){if(nx<0||ny<0||nx>=cols||ny>=rows)continue;const n=ny*cols+nx;if(changed[n]&&!seen[n]){seen[n]=1;stack.push(n);}}}
  if(!best||r.cells>best.cells)best=r;
 }
 return best;
}
// Framebuffer pixel box of a grid region; center is where a click focuses it.
export function regionBox(r,frame){const cw=frame.width/frame.cols,ch=frame.height/frame.rows;const x=Math.round(r.x0*cw),y=Math.round(r.y0*ch),width=Math.round((r.x1+1)*cw)-x,height=Math.round((r.y1+1)*ch)-y;return {x,y,width,height,center:[x+Math.floor(width/2),y+Math.floor(height/2)]};}
function regionChanges(changed,r,cols){let n=0;for(let y=r.y0;y<=r.y1;y++)for(let x=r.x0;x<=r.x1;x++)n+=changed[y*cols+x];return n;}
const sleep=ms=>new Promise(done=>setTimeout(done,ms));
function within(promise,ms,label){let timer;return Promise.race([promise,new Promise((_,fail)=>{timer=setTimeout(()=>fail(Object.assign(Error(label+' exceeded '+ms+' ms'),{name:'TimeoutError'})),ms);})]).finally(()=>clearTimeout(timer));}
// Failure records carry a bounded error text that never holds a credential:
// cookie/ticket/token/password values and long non-hex tokens are redacted.
// Lowercase hex (identities, digests) is kept for diagnosis.
export function sanitizeError(error,limit=600){
 let text=error instanceof Error||typeof error?.message==='string'?String(error.name||'Error')+': '+String(error.message):String(error);
 text=text.replace(/\u001b\[[0-9;]*[A-Za-z]/g,'')
  .replace(/__Host-[A-Za-z0-9_-]+=[^\s;'",]*/g,m=>m.slice(0,m.indexOf('=')+1)+'[redacted]')
  .replace(/\b(cookie|ticket|token|password|passwd|secret|authorization|csrf|x-csrf-token)([^\S\n]*["']?[^\S\n]*[:=][^\S\n]*["']?)(?!\[redacted\])[^\s"',;}]+/gi,'$1$2[redacted]')
  .replace(/[A-Za-z0-9+/_-]{24,}={0,2}/g,m=>/^[0-9a-f]+$/.test(m)?m:'[redacted]');
 text=text.split('\n').slice(0,8).join('\n').replace(/[^\x20-\x7e\n]/g,'?');
 return text.length>limit?text.slice(0,limit)+'...':text;
}
const firefoxContent='{ found=0; for p in /proc/[0-9]*; do test -r "$p/cmdline" || continue; tr "\\000" " " < "$p/cmdline" | grep -q -- -contentproc || continue; grep -q "^Uid:[[:space:]]*1000[[:space:]]" "$p/status" || continue; grep -q "^Seccomp:[[:space:]]*2$" "$p/status" || continue; found=1; done; test "$found" = 1; }';
const killed=source=>Object.assign(Error('browser process killed ('+source+')'),{code:'BROWSER_PROCESS_KILLED'});

export class BrowserAdapter{
 constructor(loader=loadBrowser,memory=memorySnapshot,timing=desktopTiming){this.loader=loader;this.memory=memory;this.timing=timing;this.browser=null;this.contexts={};this.pages={};this.previous=null;this.probe=null;this.failures=0;this.crashes=0;this.crashSource=null;this.crashed=new WeakSet();this.released=new WeakSet();this.aborted=null;this.rejectCrash=null;this.disconnected=false;this.run=null;this.ticker=null;this.writing=Promise.resolve();this._stage='initializing';this._step=null;this.desktopTrace=null;this.desktopAttaches=[];this.refusedTickets=new Map();this.negative=false;this.keepalive=null;this.controlKeepalive=null;this.closed=false;}
 get stage(){return this._stage;}
 // After a crash the abandoned stage work cannot advance (or write evidence):
 // its next stage transition throws the crash error.
 set stage(value){if(this.aborted&&value!=='failed')throw this.aborted;this._stage=value;this._step=null;this.report();}
 get step(){return this._step;}
 set step(value){this._step=value;this.report();}
 // Stage, step, elapsed time and memory go to <phase>-browser-progress.json on
 // every change and every 5 s. Diagnostic only: a write error never fails a phase.
 report(){const run=this.run;if(!run)return;const stage=this._stage,step=this._step;this.writing=this.writing.then(async()=>replacePrivate(run.path,{version:1,phase:run.phase,receipt_id:run.receipt_id,stage,step,elapsed_ms:Date.now()-run.started,renderer_crashes:this.crashes,crash_source:this.crashSource,admission:run.admission,memory:await this.memory()})).catch(()=>{});return this.writing;}
 // Playwright calls on a crashed page can hang indefinitely. A renderer crash,
 // an unexpected page close or a browser disconnect therefore rejects the
 // phase's crash signal at once, which every phase races its browser work against.
 abort(source){this.crashes++;this.crashSource??=source;const error=killed(source);this.aborted??=error;this.report();this.rejectCrash?.(error);}
 armCrash(){this.aborted=null;this.crashSignal=new Promise((_,reject)=>{this.rejectCrash=reject;});this.crashSignal.catch(()=>{});if(this.crashes>0){this.aborted=killed(this.crashSource??'earlier');this.rejectCrash(this.aborted);}}
 watch(page){page.on('crash',()=>{this.crashed.add(page);this.abort('renderer_crash');});page.on('close',()=>{if(!this.closed&&!this.released.has(page)&&!this.crashed.has(page))this.abort('page_closed');});}
 attach(browser){this.browser=browser;browser.on('disconnected',()=>{if(!this.closed){this.disconnected=true;this.abort('browser_disconnected');}});}
 async api(page,path,method='GET',body,desktopIndex){return page.evaluate(async({path,method,body,desktopIndex})=>{const headers={};if(method!=='GET'){const s=await fetch('/v1/session',{credentials:'same-origin'});if(s.status!==200)return {status:s.status};const v=await s.json();headers['X-CSRF-Token']=v.csrf;headers['Content-Type']='application/json';}
  // A desktop may have closed while we fetched the CSRF token.
  if(desktopIndex!==undefined){
   const r=window.__workflowSockets[desktopIndex];
   if(!r||r.closed||r.clientClose||r.socket.readyState!==WebSocket.OPEN)throw Error('desktop closed before revoke');
  }
  const r=await fetch(path,{method,headers,credentials:'same-origin',body:body===undefined?undefined:JSON.stringify(body)});let data=null;try{data=await r.json();}catch{}return {status:r.status,data};},{path,method,body,desktopIndex});}
 async setup(q){
  const sessions={};for(const role of ['operator','viewer','foreign'])sessions[role]=await tlsSession(q,role);
  const {chromium}=await this.loader(process.env.AGENTS_CLOUD_PLAYWRIGHT_MODULE);
  // Uses normal browser trust. Never --ignore-certificate-errors or ignoreHTTPSErrors.
  this.attach(await chromium.launch({headless:true}));
  for(const role of ['operator','viewer','foreign'])await this.openRole(q,role,sessions[role].cookie);
 }
 // Production trust only: setup() never passes context options. The controlled
 // fixture tests alone supply ignoreHTTPSErrors for their throwaway certificate.
 async openRole(q,role,cookie,testOnly={}){
  const context=await this.browser.newContext({viewport:{width:1440,height:1000},acceptDownloads:true,ignoreHTTPSErrors:false,...testOnly});this.contexts[role]=context;
  await context.addCookies([{name:'__Host-shapebox',value:cookie,url:q.origin,secure:true,httpOnly:true,sameSite:'Strict'}]);
  await context.addInitScript(socketObserver);await context.addInitScript(keyObserver);const page=await context.newPage();page.setDefaultTimeout(20000);this.pages[role]=page;this.watch(page);
  page.on('pageerror',()=>{if(!this.negative)this.failures++;});page.on('console',m=>{if(m.type()==='error'&&!this.negative)this.failures++;});
  await page.goto(q.origin);await page.locator('#workspace').waitFor({state:'visible'});
  const session=await this.api(page,'/v1/session');assert(session.status===200&&session.data.user.id===q.profiles[role].user_id&&!session.data.user.platform_admin,'browser session identity differs');
  const projects=await this.api(page,'/v1/projects');assert.equal(projects.status,200);const member=projects.data.projects.find(p=>p.id===q.project_id);
  if(role==='foreign')assert(!member&&projects.data.projects.some(p=>p.id===q.foreign_project_id),'foreign membership differs');else assert(member?.role===role,'project role differs');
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
 // Dashboard-terminal predicate: true only when this nonce's OK token is printed.
 // Typed text holds the token and nonce apart, so only execution joins them.
 async holds(page,condition){
  const nonce=randomBytes(12).toString('hex'),ok='WF_OK_'+nonce,no='WF_NO_'+nonce;
  const script='if '+condition+"; then r=WF_OK_; else r=WF_NO_; fi; printf '\\n%s%s\\n' \"$r\" "+shell(nonce);
  const textarea=page.locator('#terminal-screen .xterm-helper-textarea');await textarea.focus();await page.keyboard.type('sh -c '+shell(script),{delay:1});await page.keyboard.press('Enter');
  const seen=await page.waitForFunction(([ok,no])=>{const t=document.querySelector('#terminal-screen').textContent;return t.includes(ok)?'ok':t.includes(no)?'no':false;},[ok,no]);
  return await seen.jsonValue()==='ok';
 }
 async poll(page,condition,timeout,gap){const deadline=Date.now()+timeout;for(;;){if(await this.holds(page,condition))return true;if(Date.now()+gap>deadline)return false;await sleep(gap);}}
 async frame(page){const f=await page.evaluate(frameSignature,{cols:frameGrid.cols,rows:frameGrid.rows});assert(f,'desktop canvas unavailable');return f;}
 // Baseline after the desktop has been left alone, plus the cells that changed meanwhile.
 async idle(page){
  let last=null;
  for(let round=0;round<frameGrid.idleRounds;round++){
   const samples=[await this.frame(page)];const end=Date.now()+this.timing.idleMs;while(Date.now()<end){await sleep(this.timing.sampleMs);samples.push(await this.frame(page));}
   const mask=noiseMask(samples);last={baseline:samples.at(-1),mask,masked:Math.round(1000*mask.reduce((a,b)=>a+b,0)/mask.length)/1000};
   if(last.masked<=frameGrid.idleNoiseFraction)break;
  }
  return last;
 }
 // A new region of at least `fraction` of the grid, unchanged for stableSamples
 // consecutive sample pairs. Null when nothing settles before the timeout.
 async waitRegion(page,baseline,mask,fraction,timeout){
  const total=baseline.cols*baseline.rows,deadline=Date.now()+timeout;let previous=null,stable=0;
  for(;;){
   const frame=await this.frame(page),region=largestRegion(changedCells(baseline,frame,mask),frame.cols,frame.rows);
   if(region&&region.cells>=fraction*total){
    const area=(region.x1-region.x0+1)*(region.y1-region.y0+1);
    stable=previous&&regionChanges(changedCells(previous,frame,mask),region,frame.cols)<=frameGrid.stableFraction*area?stable+1:0;previous=frame;
    if(stable>=frameGrid.stableSamples)return {...regionBox(region,frame),fraction:Math.round(1000*region.cells/total)/1000};
   }else{previous=null;stable=0;}
   if(Date.now()>=deadline)return null;await sleep(this.timing.sampleMs);
  }
 }
 async desktopFocused(page){return page.evaluate(()=>{const c=document.querySelector('#desktop-screen canvas');return !!c&&document.activeElement===c;});}
 // Types lines into the desktop only while the noVNC canvas has focus. Returns
 // false (nothing typed) without focus; any keystroke that reached the
 // dashboard terminal fails desktop control outright.
 async typeDesktop(page,lines,delay){
  if(!await this.desktopFocused(page))return false;
  const keys=()=>page.evaluate(()=>({...window.__workflowKeys}));const before=await keys();assert(before&&Number.isSafeInteger(before.terminal),'desktop key observer missing');
  for(const line of lines){await page.keyboard.type(line,{delay});await page.keyboard.press('Enter');}
  const after=await keys();
  if(after.terminal!==before.terminal)throw Object.assign(Error('desktop input reached the dashboard terminal'),{code:'DESKTOP_CONTROL_UNOBSERVED'});
  return true;
 }
 async clickFrame(canvas,frame,[x,y]){const box=await canvas.boundingBox();assert(box&&box.width>0&&box.height>0,'desktop canvas not visible');await canvas.click({position:{x:(x+.5)*box.width/frame.width,y:(y+.5)*box.height/frame.height}});}
 // Bounded attempts, one per launch path. Each attempt types the control marker
 // only into a window that appeared and settled, after clicking inside it, and
 // passes only when the dashboard terminal reads back the exact marker. Each
// attempt writes its own fresh path, so a late write from an earlier attempt or
// run can never satisfy a later check.
 async desktopTerminal(page,q,prefix){
  const t=this.timing,canvas=page.locator('#desktop-screen canvas'),trace={attempts:[]};this.desktopTrace=trace;
  // noVNC (core/input/keyboard.js) sends macOS Option as Mode_switch and Command
  // as Alt_L, as TigerVNC does. The executor's Linux Chromium sends Alt as Alt_L.
  const alt=await page.evaluate(()=>/Mac|iPhone|iPad|iPod/.test(navigator.platform))?'Meta':'Alt';
  for(const strategy of launchStrategies){
   const attempt={strategy,masked:null,launcher:null,window:null,focused:null,marker:false};trace.attempts.push(attempt);
   this.step='desktop_idle';const {baseline,mask,masked}=await this.idle(page);attempt.masked=masked;
   this.step='launch_'+strategy;
   if(strategy==='dock_terminal'){if(baseline.width!==dockTerminal.width||baseline.height!==dockTerminal.height){attempt.window='unsupported_geometry';continue;}await this.clickFrame(canvas,baseline,dockTerminal.point);}
   else{
    await canvas.focus();if(!await this.desktopFocused(page)){attempt.focused=false;continue;}
    if(strategy==='ctrl_alt_t')await page.keyboard.press('Control+'+alt+'+t');
    else{
     await page.keyboard.press(alt+'+F2');this.step='desktop_launcher';const launcher=await this.waitRegion(page,baseline,mask,frameGrid.launcherFraction,t.launcherMs);attempt.launcher=!!launcher;
     if(!launcher){await page.keyboard.press('Escape');continue;}
     if(!await this.typeDesktop(page,['xfce4-terminal --disable-server'],30)){attempt.focused=false;continue;}
    }
   }
   this.step='desktop_terminal_window';const window=await this.waitRegion(page,baseline,mask,frameGrid.windowFraction,t.windowMs);
   attempt.window=window?{x:window.x,y:window.y,width:window.width,height:window.height,fraction:window.fraction}:false;if(!window)continue;
   this.step='desktop_control_marker';await this.clickFrame(canvas,baseline,window.center);
   const marker=prefix+randomBytes(16).toString('hex');
   attempt.focused=await this.typeDesktop(page,['printf %s '+shell(q.receipt_id)+' > '+shell(marker)],5);if(!attempt.focused)continue;
   if(await this.poll(page,'test "$(cat '+shell(marker)+' 2>/dev/null)" = '+shell(q.receipt_id),t.markerMs,t.probeGapMs)){attempt.marker=true;return {frame:baseline,center:window.center};}
  }
  throw Object.assign(Error('desktop control marker not observed after '+trace.attempts.length+' launch attempts'),{code:'DESKTOP_CONTROL_UNOBSERVED'});
 }
 async currentDesktop(page){return page.evaluate(()=>{const r=[...window.__workflowSockets].reverse().find(x=>x.url.includes('/desktops/')&&x.opened&&!x.closed);if(!r)return null;return {index:window.__workflowSockets.indexOf(r),url:r.url,openedAt:r.openedAt,messages:r.messages};});}
 // The control plane grants one live desktop attachment per machine across every
 // session and mode (internal/machines/desktop_ticket.go). The gateway releases
 // an attachment only after its stream ends, up to ~3 s after the browser socket
 // closed (relay join, node close, then release), so an attach that follows a
 // release first waits releaseSettleMs from that close.
 //
 // Refusals are untyped, so the adapter classifies what it can see. Retried at
 // most once, and only for an attach that follows a release: a socket the
 // gateway upgraded and then dropped before sending any byte (the ticket-consume
 // refusal, which is how a busy machine is refused). Never retried: an HTTP
 // upgrade rejection (origin, session, authorization or stream capacity are all
 // checked before the upgrade), a stream that closed after carrying data, a
 // client-side close, a failed ticket issuance, or any refusal of a phase's first
 // attach (no earlier attachment of this run can hold the machine). No stage
 // that expects a refusal (viewer input, foreign attach, stale or deleted
 // session) uses this helper.
 //
 // A refused ticket stays unconsumed until it expires (ticketTtlMs) and a
 // desktop session holds at most 2 unconsumed tickets, so the retry waits for
 // an earlier refused ticket of the same session to expire when it would be the
 // third. Console errors of a refused attempt do not count against
 // console_clean. Every attach is recorded in desktopAttaches (evidence).
 async attachDesktop(page,released=null){
  const t=this.timing,record={stage:this.stage,attempts:0,refused:[]};this.desktopAttaches.push(record);
  const until=async at=>{const ms=at-Date.now();if(ms>0)await page.waitForTimeout(ms);};
  if(released!==null)await until(released+t.releaseSettleMs);
  for(let attempt=1;;attempt++){
   const before=await page.evaluate(()=>window.__workflowSockets.length),failures=this.failures;record.attempts=attempt;
   await page.locator('#desktop-connect').click();
   const r=await (await page.waitForFunction(before=>{
    const s=window.__workflowSockets.slice(before).find(x=>x.url.includes('/desktops/'));
    if(!s)return document.querySelector('#desktop-status').textContent.startsWith('Desktop unavailable')?{outcome:'ticket_refused'}:false;
    if(s.closed)return {outcome:!s.opened?'upgrade_rejected':s.clientClose?'client_closed':s.messages>0?'closed_after_data':'refused',url:s.url};
    return s.opened&&document.querySelector('#desktop-status').textContent.startsWith('Connected')?{outcome:'connected'}:false;
   },before)).jsonValue();
   if(r.outcome==='connected')return attempt;
   record.refused.push(r.outcome);
   assert(r.outcome==='refused','desktop attach failed: '+r.outcome+' (not retried)');
   assert(released!==null,'desktop attach refused with no earlier attachment to release (not retried)');
   assert(attempt<2,'desktop attach refused twice (one live attachment per machine)');
   this.failures=failures;
   const now=Date.now(),refused=(this.refusedTickets.get(r.url)||[]).filter(at=>at+t.ticketTtlMs>now);refused.push(now);this.refusedTickets.set(r.url,refused);
   await until(Math.max(now+t.attachRetryMs,refused.length>=2?refused[refused.length-2]+t.ticketTtlMs+1000:0));
  }
 }
 async connectDesktop(page,q,mode,released=null){await this.row(page,q).getByRole('button',{name:mode==='view'?'View desktop':'Control desktop',exact:true}).click();await this.attachDesktop(page,released);await page.locator('#desktop-screen canvas').waitFor();const c=await this.currentDesktop(page);assert(c&&c.messages>0,'desktop has no real framebuffer stream');return c;}
 async checkDesktopClose(page,index,outcome){
  await this.closedSocket(page,index);
  assert(await page.evaluate(({index,outcome})=>{
   const r=window.__workflowSockets[index];
   return !r.clientClose&&r[outcome]===true;
  },{index,outcome}),'unexpected desktop closure');
 }
 async probeViewer(page,index){
  await page.evaluate(index=>{
   const r=window.__workflowSockets[index];
   // send() silently drops input once a WebSocket is closing or closed.
   if(!r||r.closed||r.clientClose||r.socket.readyState!==WebSocket.OPEN)throw Error('desktop closed before viewer input');
   r.socket.send(new Uint8Array([4,1,0,0,0,0,0,65]));
  },index);
  await this.checkDesktopClose(page,index,'relayEnded');
 }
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
 async desktopControl(page,q,checks){
  this.stage='desktop_control';const control=await this.connectDesktop(page,q,'control');checks.desktop_rendered=true;
  // The gateway closes a stream with no client message for 60 s; readiness and
  // Firefox polling can be quiet that long, so send the renewal stage's request.
  // It only sends on the already open stream: it never reconnects, and the
  // gateway's own expiry, renewal and revocation checks still close it.
  const keepalive=setInterval(()=>{page.evaluate(index=>{const r=window.__workflowSockets[index];if(r&&!r.closed)r.socket.send(new Uint8Array([3,1,0,0,0,0,0,1,0,1]));},control.index).catch(()=>{});},10000);keepalive.unref?.();this.controlKeepalive=keepalive;
  try{
   const canvas=page.locator('#desktop-screen canvas'),terminal=await this.desktopTerminal(page,q,'/tmp/workflow-control-');checks.control_input=true;
   // Firefox starts as the desktop user from the verified desktop terminal, then
   // the dashboard terminal polls for its sandboxed content process.
   this.step='desktop_firefox';await this.clickFrame(canvas,terminal.frame,terminal.center);assert(await this.typeDesktop(page,['nohup firefox about:blank >/dev/null 2>&1 &'],5),'desktop lost focus before Firefox launch');
   assert(await this.poll(page,firefoxContent,this.timing.firefoxMs,this.timing.firefoxGapMs),'Firefox content process not observed');checks.firefox_launched=true;
  }finally{clearInterval(keepalive);if(this.controlKeepalive===keepalive)this.controlKeepalive=null;}
  return control;
 }
 async desktops(q,checks){
  const page=this.pages.operator,viewer=this.pages.viewer;let control=await this.desktopControl(page,q,checks);
  this.stage='desktop_renewal';const started=Date.now();while(Date.now()-started<41000){await page.evaluate(index=>{const r=window.__workflowSockets[index];if(r.closed)throw Error('desktop closed');r.socket.send(new Uint8Array([3,1,0,0,0,0,0,1,0,1]));},control.index);await page.waitForTimeout(5000);}
  assert(await this.currentDesktop(page));checks.renewed_over_40_seconds=true;
  await page.locator('#desktop-disconnect').click();await this.closedSocket(page,control.index);checks.disconnect_closed=true;await this.attachDesktop(page,Date.now());const reconnected=await this.currentDesktop(page);assert(reconnected&&reconnected.url===control.url&&reconnected.index!==control.index);if(q.phase==='initial')checks.reconnected_stream_active=true;control=reconnected;
  // One live attachment per machine: the operator releases control before the
  // viewer attaches, and attaches control again for the revocation check.
  // The viewer's hostile input must close only the viewer's own stream; with
  // one attachment per machine there is no concurrent operator stream to keep.
  this.stage='viewer_gateway_refusal';await page.locator('#desktop-disconnect').click();await this.closedSocket(page,control.index);const operatorReleased=Date.now();
  await this.select(viewer,q);const view=await this.connectDesktop(viewer,q,'view',operatorReleased);checks.viewer_rendered=true;
  let viewerClosed;this.negative=true;try{await this.probeViewer(viewer,view.index);viewerClosed=Date.now();checks.viewer_input_refused=true;}finally{this.negative=false;}
  this.stage='desktop_revocation';await this.attachDesktop(page,viewerClosed);const restored=await this.currentDesktop(page);assert(restored&&restored.url===control.url&&restored.index!==control.index);control=restored;const path=new URL(control.url).pathname.replace(/\/attach$/,'');const revoked=await this.api(page,path,'DELETE',{},control.index);assert.equal(revoked.status,200);await this.checkDesktopClose(page,control.index,'revoked');checks.revocation_closed=true;
 }
 async terminalBoundary(q,checks){
  this.stage='cross_project_terminal';
  const page=this.pages.operator;
  const observe=()=>page.evaluate(()=>window.__workflowSockets.map(({url,protocol,opened,closed,messages})=>({url,protocol,opened,closed,messages})));
  const path=liveTerminalPath(q,await observe());
  const foreign=await tlsSession(q,'foreign');
  this.negative=true;
  try{
   const ticket=await this.api(this.pages.foreign,path+'/tickets','POST',{mode:'control'});
   assert(ticket.status===403&&ticket.data?.error==='unauthorized','missing terminal ticket denial');
   checks.cross_project_terminal_ticket_denied=true;
   await requireDeniedUpgrade(q,foreign.cookie,path+'/attach','terminal');
   assert.equal(liveTerminalPath(q,await observe()),path,'operator terminal changed during denial');
   checks.cross_project_terminal_attach_denied=true;
  }finally{this.negative=false;}
 }
 async crossProject(q,checks){
  this.stage='cross_project';const op=this.pages.operator,foreign=this.pages.foreign;
  const base='/v1/projects/'+q.project_id+'/machines/'+q.machine_id+'/desktops';const created=await this.api(op,base,'POST',{key:q.receipt_id,mode:'control'});assert.equal(created.status,202);assert(id.test(created.data.desktop.id));const path=base+'/'+created.data.desktop.id;
  try{
   const issued=await this.api(op,path+'/tickets','POST',{});assert.equal(issued.status,201);assert(typeof issued.data.ticket==='string'&&issued.data.ticket);
   this.negative=true;
   const denied=await this.api(foreign,path);assert(denied.status===403&&denied.data?.error==='unauthorized','missing desktop authorization denial');
   const foreignSession=await tlsSession(q,'foreign');await requireDeniedUpgrade(q,foreignSession.cookie,path+'/attach','desktop');checks.cross_project_attach_denied=true;
   const attempt=await foreign.evaluate(({path,ticket})=>new Promise((done,fail)=>{let opened=false;const socket=new WebSocket('wss://'+location.host+path+'/attach','shapebox-desktop-v1');const timer=setTimeout(()=>{socket.close();fail(Error('foreign socket timeout'));},5000);socket.onopen=()=>{opened=true;socket.send(JSON.stringify({ticket}));};socket.onmessage=()=>{clearTimeout(timer);socket.close();fail(Error('foreign stream admitted'));};socket.onerror=()=>{};socket.onclose=()=>{clearTimeout(timer);done({closed:true,opened});};}),{path,ticket:issued.data.ticket});assert(attempt.closed&&!attempt.opened,'foreign desktop socket opened');checks.cross_project_ticket_denied=true;
  }finally{this.negative=false;const cleanup=await this.api(op,path,'DELETE',{});assert.equal(cleanup.status,200,'desktop probe cleanup failed');}
 }
 async startProbe(q){
  // Independent normal-API RFB session remains open while the outer runner stops
  // the VM. Unlike a dashboard panel, it cannot self-close on inventory polling.
  const page=await this.contexts.operator.newPage();page.setDefaultTimeout(20000);this.watch(page);await page.goto(q.origin);
  const base='/v1/projects/'+q.project_id+'/machines/'+q.machine_id+'/desktops';const c=await this.api(page,base,'POST',{key:randomBytes(16).toString('hex'),mode:'control'});assert.equal(c.status,202);const path=base+'/'+c.data.desktop.id;const t=await this.api(page,path+'/tickets','POST',{});assert.equal(t.status,201);
  await page.evaluate(async({path,ticket})=>{const {default:RFB}=await import('/vendor/novnc/core/rfb.js');const target=document.createElement('div');document.body.append(target);const socket=new WebSocket('wss://'+location.host+path+'/attach','shapebox-desktop-v1');socket.binaryType='arraybuffer';await new Promise((done,fail)=>{socket.onopen=()=>{socket.send(JSON.stringify({ticket}));const rfb=new RFB(target,socket,{shared:true});window.__workflowProbe=rfb;rfb.addEventListener('connect',done);rfb.addEventListener('securityfailure',()=>fail(Error('RFB refused')));};socket.onerror=()=>fail(Error('RFB socket failed'));setTimeout(()=>fail(Error('RFB deadline')),15000);});},{path,ticket:t.data.ticket});
  const socket=await this.currentDesktop(page);assert(socket);this.probe={page,path,index:socket.index,generation:q.generation};
  this.keepalive=setInterval(()=>{page.evaluate(index=>{const r=window.__workflowSockets[index];if(r&&!r.closed)r.socket.send(new Uint8Array([3,1,0,0,0,0,0,1,0,1]));},socket.index).catch(()=>{});},10000);
 }
 async beforeLifecycle(action,nonce){
  assert(['stop','delete'].includes(action)&&id.test(nonce),'invalid lifecycle barrier');
  assert(this.previous?.phase===(action==='stop'?'initial':'cold_restart')&&this.probe&&!this.pendingLifecycle,'out-of-order lifecycle barrier');
  const alive=await this.probe.page.evaluate(index=>{const r=window.__workflowSockets[index];return r?.opened&&!r.closed&&r.socket.readyState===WebSocket.OPEN;},this.probe.index);assert(alive,'original lifecycle stream already closed');
  const q=this.previous;const inventory=await this.api(this.probe.page,'/v1/projects/'+q.project_id+'/machines?id='+encodeURIComponent(q.machine_id));assert.equal(inventory.status,200);const machine=inventory.data.machines.find(m=>m.id===q.machine_id);assert(machine?.runtime_current===true&&machine.observed_state==='running'&&machine.generation===q.generation,'lifecycle source is not current running');
  // Timestamp is sampled in the same browser clock as the socket close event.
  const at=await this.probe.page.evaluate(index=>{const r=window.__workflowSockets[index];if(r.closed||r.socket.readyState!==WebSocket.OPEN)throw Error('stream closed during barrier');return Date.now();},this.probe.index);
  this.pendingLifecycle={action,at,generation:q.generation};return {receipt_id:nonce,completed:true};
 }
 async previousClosed(q,checks){
  assert(this.probe&&this.probe.generation===(q.phase==='cold_restart'?this.previous.generation:q.generation),'missing original lifecycle probe');
  assert(this.pendingLifecycle?.action===(q.phase==='cold_restart'?'stop':'delete')&&this.pendingLifecycle.generation===this.probe.generation,'missing live-before-mutation barrier');
  await this.closedSocket(this.probe.page,this.probe.index,true,this.pendingLifecycle.at);checks.lifecycle_stream_closed=true;
  this.negative=true;try{const t=await this.api(this.probe.page,this.probe.path+'/tickets','POST',{});assert([403,409].includes(t.status),'old desktop ticket accepted');if(q.phase==='cold_restart')checks.stale_generation_refused=true;else checks.deleted_machine_attach_denied=true;}finally{this.negative=false;}
  clearInterval(this.keepalive);this.keepalive=null;this.released.add(this.probe.page);await this.probe.page.close();this.probe=null;this.pendingLifecycle=null;
 }
 // Browser work for one phase. It runs raced against the crash signal, so a
 // hung Playwright call after a crash never delays the failure record.
 async browserWork(q,checks,requestPath){
  this.stage='browser_setup';if(!this.browser)await this.setup(q);
  if(q.phase!=='initial'){this.stage='lifecycle_closure';await this.previousClosed(q,checks);}
  if(q.phase==='deleted'){await this.close();checks.executor_owned_sessions_closed=true;return;}
  this.stage='machine_row';await this.select(this.pages.operator,q);
  await this.terminalPersistence(this.pages.operator,q,checks);await this.terminalBoundary(q,checks);await this.files(this.pages.operator,q,checks);await this.desktops(q,checks);await this.crossProject(q,checks);
  assert.equal(this.failures,0,'unexpected browser console/page failure');checks.console_clean=true;
  this.stage='lifecycle_probe';await this.startProbe(q);
  const png=await this.screenshot(this.pages.operator);this.stage='evidence';const image=join(dirname(requestPath),q.phase+'-browser.png');this.live();await writeFile(image,png,{flag:'wx',mode:0o600});
  this.live();await writeFile(join(dirname(requestPath),q.phase+'-browser-evidence.json'),JSON.stringify({version:1,phase:q.phase,receipt_id:q.receipt_id,project_id:q.project_id,machine_id:q.machine_id,generation:q.generation,screenshot_sha256:hash(png),foreign_project_id:q.foreign_project_id,browser_version:this.browser.version(),tls:'normal browser trust plus supplied-CA session preflight',cross_project_ticket_boundary:'foreign authorization refused before ticket consumption',desktop_attaches:this.desktopAttaches,checks}),{flag:'wx',mode:0o600});
 }
 // Abandoned work (after a crash rejected the phase) never writes evidence.
 live(){if(this.aborted)throw this.aborted;}
 // Screenshots mask credential-bearing fields. The adapter never fills them
 // (it opens no preview and types no password), so this is defence in depth.
 screenshot(page,options={}){return page.screenshot({...options,mask:[page.locator('#preview-ticket, input[type="password"]')],maskColor:'#000'});}
 // Bounded failure captures: the stage's page and, in a desktop stage, the noVNC
 // framebuffer. A crashed, closed or disconnected page is not touched.
 async capture(directory,phase,stage){
  const out={screenshot:null,framebuffer:null,capture_errors:[]};
  const page=stage==='viewer_gateway_refusal'?this.pages.viewer:stage==='lifecycle_closure'?this.probe?.page:this.pages.operator;
  if(!page||this.disconnected||this.crashed.has(page)||page.isClosed?.()!==false){out.capture_errors.push('page unavailable');return out;}
  const ms=this.timing.captureMs;
  try{const png=await within(this.screenshot(page,{timeout:ms}),ms,'screenshot');const file=phase+'-browser-failure.png';await writeFile(join(directory,file),png,{flag:'wx',mode:0o600});out.screenshot={file,sha256:hash(png)};}
  catch(e){out.capture_errors.push('screenshot: '+sanitizeError(e,200));}
  if(desktopStages.has(stage)){
   try{
    const url=await within(page.evaluate(()=>{const c=document.querySelector('#desktop-screen canvas');return c&&c.width?c.toDataURL('image/png'):null;}),ms,'framebuffer');
    if(typeof url!=='string'||!url.startsWith('data:image/png;base64,'))out.capture_errors.push('framebuffer: no desktop canvas');
    else{const png=Buffer.from(url.slice(22),'base64');const file=phase+'-desktop-framebuffer.png';await writeFile(join(directory,file),png,{flag:'wx',mode:0o600});out.framebuffer={file,sha256:hash(png),width:png.readUInt32BE(16),height:png.readUInt32BE(20)};}
   }catch(e){out.capture_errors.push('framebuffer: '+sanitizeError(e,200));}
  }
  return out;
 }
 async phase(requestPath,nonce){
  await privateFile(dirname(requestPath),true);const q=validateRequest(await readPrivate(requestPath));assert(q.receipt_id===nonce,'transport nonce differs');assert(dirname(q.receipt_path)===dirname(requestPath),'receipt escapes private run');validateNext(this.previous,q);const checks={};
  this.run={phase:q.phase,receipt_id:q.receipt_id,started:Date.now(),path:join(dirname(requestPath),q.phase+'-browser-progress.json'),admission:null};this.desktopTrace=null;this.desktopAttaches=[];
  this.ticker=setInterval(()=>this.report(),5000);this.ticker.unref?.();
  try{
   // Deletion only closes resources, so it is never refused for memory.
   if(q.phase!=='deleted'){this.stage='memory_admission';const admission=memoryAdmission(await this.memory());this.run.admission=admission;if(!admission.admitted){const e=Error('host memory unavailable');e.code='HOST_MEMORY_UNAVAILABLE';throw e;}}
   this.armCrash();const work=this.browserWork(q,checks,requestPath);work.catch(()=>{});await Promise.race([work,this.crashSignal]);
   // A renderer crash or browser disconnect anywhere in the phase fails it, even
   // when every named check already passed on another page.
   assert.equal(this.crashes,0,'browser process killed');validateChecks(q,checks);const receipt={project_id:q.project_id,machine_id:q.machine_id,generation:q.generation,phase:q.phase,receipt_id:q.receipt_id,checks};const f=await open(q.receipt_path,'wx',0o600);try{await f.writeFile(JSON.stringify(receipt));await f.sync();}finally{await f.close();}
   this.previous=q;this.stage='completed';return {receipt_id:nonce,completed:true};
  }catch(error){
   // Record before closing: closing a browser under memory pressure can stall
   // until the process is killed, which previously left no record at all.
   // Captures are bounded; the record holds no cookie, ticket or password.
   const stage=this._stage,step=this._step,directory=dirname(requestPath),memory=await this.memory().catch(()=>null);
   const captured=await this.capture(directory,q.phase,stage).catch(e=>({screenshot:null,framebuffer:null,capture_errors:[sanitizeError(e,200)]}));
   const record={completed:false,stage,step,classification:failureClassification(error,this.crashes),error:sanitizeError(error),receipt_id:nonce,renderer_crashes:this.crashes,crash_source:this.crashSource,elapsed_ms:Date.now()-this.run.started,recorded_at:new Date().toISOString(),desktop:this.desktopTrace,desktop_attaches:this.desktopAttaches,...captured,memory};
   try{await writeFile(join(directory,q.phase+'-browser-failure.json'),JSON.stringify(record),{flag:'wx',mode:0o600});}
   finally{this.stage='failed';await this.close().catch(()=>{});}
   throw Error('browser acceptance failed');
  }finally{clearInterval(this.ticker);this.ticker=null;await this.writing;this.run=null;}
 }
 async close(){if(this.closed)return;this.closed=true;clearInterval(this.ticker);this.ticker=null;clearInterval(this.keepalive);this.keepalive=null;clearInterval(this.controlKeepalive);this.controlKeepalive=null;if(this.browser){await this.browser.close();this.browser=null;}this.probe=null;}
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
