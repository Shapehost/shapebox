// Desktop control readiness, failure diagnostics and crash handling.
// Chromium tests drive the shipped dashboard and vendored noVNC against
// m3_browser_executor/memory_probe_fake.mjs, a loopback synthetic control plane
// whose desktop models the actual Xfce image (no Alt+F2 launcher). Not guest or
// M3 acceptance; the Docker measurement is m3_browser_executor/memory_probe.py.
import test from 'node:test';
import {runInNewContext} from 'node:vm';
import assert from 'node:assert/strict';
import https from 'node:https';
import {observeA1Denials} from './m3_fm_a1_observer.mjs';
import {observeMembershipRemoval} from './m3_fm_a2_browser.mjs';
import {spawn,spawnSync} from 'node:child_process';
import {createInterface} from 'node:readline';
import {createHash,randomBytes} from 'node:crypto';
import {mkdir,mkdtemp,realpath,chmod,writeFile,readFile,readdir,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {loadBrowser} from './snapshot_recovery_browser.mjs';
import {BrowserAdapter,socketObserver,requiredChecks,changedCells,noiseMask,largestRegion,regionBox,sanitizeError,failureClassification,desktopTiming,launchStrategies,dockTerminal} from './persistent_workflow_browser.mjs';

const hex=()=>randomBytes(16).toString('hex'),sha=b=>createHash('sha256').update(b).digest('hex');
const json=async path=>JSON.parse(await readFile(path,'utf8'));
const admit=async()=>({host_available_mib:4000,host_total_mib:4000,host_pressure_full_avg10:0,container_current_mib:0,container_peak_mib:0,container_max_mib:768,container_oom:0,container_oom_kill:0});
const fast={...desktopTiming,idleMs:400,sampleMs:100,launcherMs:1500,windowMs:9000,markerMs:4000,probeGapMs:300,firefoxMs:8000,firefoxGapMs:500,captureMs:3000};

function frame(fill,{cols=8,rows=5,width=160,height=100}={}){const cells=[];for(let i=0;i<cols*rows;i++)cells.push(...fill(i%cols,Math.floor(i/cols)));return {width,height,cols,rows,cells};}

test('framebuffer readiness finds the largest new region and ignores idle noise',()=>{
 const base=frame(()=>[20,30,50]);
 // A 4x3 "window" at (1,1) plus one noisy clock cell at (7,0).
 const next=frame((x,y)=>x>=1&&x<=4&&y>=1&&y<=3?[0,0,0]:x===7&&y===0?[200,0,0]:[20,30,50]);
 const changed=changedCells(base,next);assert.equal(changed.reduce((a,b)=>a+b),13);
 const r=largestRegion(changed,8,5);assert.deepEqual(r,{cells:12,x0:1,y0:1,x1:4,y1:3});
 assert.deepEqual(regionBox(r,next),{x:20,y:20,width:80,height:60,center:[60,50]});
 // Cells that changed while idle are masked out of every later comparison.
 const clock=frame((x,y)=>x===7&&y===0?[90,0,0]:[20,30,50]);const mask=noiseMask([base,clock,base]);
 // Dilated by one cell: (6,0), (7,0), (6,1), (7,1).
 assert.deepEqual([...mask.keys()].filter(i=>mask[i]),[6,7,14,15]);assert.equal(changedCells(base,next,mask).reduce((a,b)=>a+b),12);
 // Small differences are below the per-cell threshold; geometry changes fail closed.
 assert.equal(changedCells(base,frame(()=>[25,35,55])).reduce((a,b)=>a+b),0);
 assert.throws(()=>changedCells(base,frame(()=>[0,0,0],{width:320})),/geometry/);
 assert.equal(largestRegion(new Uint8Array(40),8,5),null);
 assert.deepEqual([...launchStrategies],['ctrl_alt_t','dock_terminal','alt_f2']);assert.deepEqual(dockTerminal.point,[568,776]);
});

test('failure error text is bounded and never carries a credential',()=>{
 const ticket=randomBytes(32).toString('base64url'),id=hex();
 const text=sanitizeError(Object.assign(Error(`page.evaluate: Cookie: __Host-shapebox=${ticket}; {"ticket":"${ticket}","csrf":"csrf-operator"} password=hunter2 receipt ${id} digest ${'a'.repeat(64)}\n\u001b[31mline2\u001b[0m\n3\n4\n5\n6\n7\n8\n9`),{name:'TimeoutError'}));
 assert(!text.includes(ticket)&&!text.includes('hunter2')&&!text.includes('csrf-operator'),text);
 assert(text.startsWith('TimeoutError: page.evaluate: Cookie: [redacted];')&&text.includes(id)&&text.includes('a'.repeat(64))&&text.includes('line2')&&!text.includes('\u001b'));
 assert.equal(text.split('\n').length,8);assert(sanitizeError(Error('x'.repeat(5000)+' y')).length<=603);
 assert.equal(sanitizeError('plain'),'plain');
 assert.equal(failureClassification(Object.assign(Error('x'),{code:'DESKTOP_CONTROL_UNOBSERVED'}),0),'desktop_control_unobserved');
 assert.equal(failureClassification(Object.assign(Error('x'),{code:'BROWSER_PROCESS_KILLED'}),0),'browser_process_killed');
});

async function privateDir(prefix){const dir=await realpath(await mkdtemp(join(tmpdir(),prefix)));await chmod(dir,0o700);return dir;}
async function request(dir,f,phase='initial'){
 const q={phase,generation:1,project_id:f.project,foreign_project_id:f.foreign,machine_id:f.machine,receipt_id:hex(),marker:f.marker,origin:f.origin,ca_file:join(dir,'ca.pem'),file_sha256:sha(f.content),file_bytes:65536,file_name:'workflow-'+f.marker,data_path:'/data/workflow-'+f.marker,package:'hello',package_version:'2.10-3build1',profiles:Object.fromEntries(['operator','viewer','foreign'].map(r=>[r,{user_id:f.users[r],state_dir:join(dir,r)}])),required_checks:[...requiredChecks(phase)],receipt_path:join(dir,phase+'-receipt.json')};
 // The native cross-project checks authenticate independently of Chromium.
 if(f.dir){
  await writeFile(q.ca_file,await readFile(join(f.dir,'cert.pem')),{mode:0o600});
  for(const [role,profile] of Object.entries(q.profiles)){
   await mkdir(profile.state_dir,{mode:0o700});
   const session={version:1,origin:q.origin,user_id:profile.user_id,cookie:role,expires_at:new Date(Date.now()+3600000).toISOString()};
   await writeFile(join(profile.state_dir,'session.json'),JSON.stringify(session),{mode:0o600});
  }
 }
 const path=join(dir,phase+'.json');await writeFile(path,JSON.stringify(q),{mode:0o600});return {q,path};
}
async function fake(desktop){
 const dir=await privateDir('desktop-fake-'),key=join(dir,'key.pem'),cert=join(dir,'cert.pem');
 assert.equal(spawnSync('openssl',['req','-x509','-newkey','rsa:2048','-nodes','-keyout',key,'-out',cert,'-days','1','-subj','/CN=127.0.0.1','-addext','subjectAltName=IP:127.0.0.1'],{stdio:'ignore'}).status,0);
 const f={dir,project:hex(),foreign:hex(),machine:hex(),marker:hex(),users:{operator:hex(),viewer:hex(),foreign:hex()},content:randomBytes(65536)};
 await writeFile(join(dir,'fake.json'),JSON.stringify({project:f.project,foreign:f.foreign,machine:f.machine,template:hex(),node:hex(),users:f.users,fb:{w:1280,h:800},file_name:'workflow-'+f.marker,file_hex:f.content.toString('hex'),desktop}));
 const child=spawn(process.execPath,[fileURLToPath(new URL('./m3_browser_executor/memory_probe_fake.mjs',import.meta.url)),key,cert,'0',join(dir,'fake.json')],{stdio:['pipe','pipe','inherit']});
 const lines=createInterface({input:child.stdout})[Symbol.asyncIterator]();
 const port=JSON.parse((await lines.next()).value).listening;f.origin='https://127.0.0.1:'+port;
 f.command=async line=>{child.stdin.write(line+'\n');return JSON.parse((await lines.next()).value);};f.desktop=()=>f.command('desktop');
 f.close=async()=>{child.kill();await new Promise(done=>child.once('exit',done));await rm(dir,{recursive:true});};
 return f;
}
// Test-only setup: the throwaway fixture certificate is accepted here, and only
// here. Production setup() never passes context options (see the integration test).
function adapterFor(timing=fast,engine='chromium'){
 const adapter=new BrowserAdapter(undefined,admit,timing);
 adapter.setup=async function(q){const browsers=await loadBrowser();this.attach(await browsers[engine].launch({headless:true}));for(const role of ['operator','viewer','foreign'])await this.openRole(q,role,role,{ignoreHTTPSErrors:true});};
 return adapter;
}
async function untilStep(adapter,step,timeout=60000){const end=Date.now()+timeout;while(adapter.step!==step){assert(Date.now()<end,'step '+step+' not reached; at '+adapter.stage+'/'+adapter.step);await new Promise(done=>setTimeout(done,50));}}

test('slow terminal: control marker is typed only after the window settles',{timeout:120000},async()=>{
 // 6 s exceeds the old fixed 2 s wait: those keystrokes would have been lost.
 const f=await fake({terminal_delay_ms:6000});const dir=await privateDir('desktop-run-');const adapter=adapterFor();
 try{
  const {q}=await request(dir,f);await adapter.setup(q);const page=adapter.pages.operator;
  await adapter.select(page,q);await adapter.terminal(page,q);const checks={};
  await adapter.desktopControl(page,q,checks);
  assert.deepEqual(checks,{desktop_rendered:true,control_input:true,firefox_launched:true});
  assert.deepEqual(adapter.desktopTrace.attempts.map(a=>[a.strategy,a.marker]),[['ctrl_alt_t',true]]);
  assert(adapter.desktopTrace.attempts[0].window.fraction>=0.3,'terminal window region');
  const d=await f.desktop();assert.equal(d.lost_keys,0,'a keystroke reached no window');assert.equal(d.markers,1);assert.equal(d.terminals,1);assert.equal(d.firefox,true);
 }finally{await adapter.close();await f.close();await rm(dir,{recursive:true});}
});

test('no keyboard shortcut and an unfocused new window: dock launcher plus click-to-focus',{timeout:120000},async()=>{
 const f=await fake({shortcut:false,focus_new:false,terminal_delay_ms:800});const dir=await privateDir('desktop-run-');const adapter=adapterFor({...fast,windowMs:3000});
 try{
  const {q}=await request(dir,f);await adapter.setup(q);const page=adapter.pages.operator;
  await adapter.select(page,q);await adapter.terminal(page,q);const checks={};
  await adapter.desktopControl(page,q,checks);assert.equal(checks.control_input,true);
  assert.deepEqual(adapter.desktopTrace.attempts.map(a=>[a.strategy,a.window!==false,a.marker]),[['ctrl_alt_t',false,false],['dock_terminal',true,true]]);
  const d=await f.desktop();assert.equal(d.shortcut,1);assert.equal(d.dock,1);assert.equal(d.markers,1);assert.equal(d.lost_keys,0);
 }finally{await adapter.close();await f.close();await rm(dir,{recursive:true});}
});

test('legacy Alt+F2 launcher path works only where a launcher exists',{timeout:120000},async()=>{
 const f=await fake({shortcut:false,dock:false,appfinder:true,terminal_delay_ms:500});const dir=await privateDir('desktop-run-');const adapter=adapterFor({...fast,windowMs:2500});
 try{
  const {q}=await request(dir,f);await adapter.setup(q);const page=adapter.pages.operator;
  await adapter.select(page,q);await adapter.terminal(page,q);const checks={};
  await adapter.desktopControl(page,q,checks);assert.equal(checks.control_input,true);
  assert.deepEqual(adapter.desktopTrace.attempts.map(a=>[a.strategy,a.launcher,a.marker]),[['ctrl_alt_t',null,false],['dock_terminal',null,false],['alt_f2',true,true]]);
  const d=await f.desktop();assert.equal(d.alt_f2,1);assert.equal(d.markers,1);
 }finally{await adapter.close();await f.close();await rm(dir,{recursive:true});}
});

test('windows that never run the typed marker fail closed',{timeout:120000},async()=>{
 const f=await fake({inert:true,terminal_delay_ms:300});const dir=await privateDir('desktop-run-');const adapter=adapterFor({...fast,markerMs:1500});
 try{
  const {q}=await request(dir,f);await adapter.setup(q);const page=adapter.pages.operator;
  await adapter.select(page,q);await adapter.terminal(page,q);const checks={};
  await assert.rejects(adapter.desktopControl(page,q,checks),e=>e.code==='DESKTOP_CONTROL_UNOBSERVED');
  assert.deepEqual(checks,{desktop_rendered:true});
  assert.deepEqual(adapter.desktopTrace.attempts.map(a=>[a.strategy,!!a.window,a.marker]),[['ctrl_alt_t',true,false],['dock_terminal',true,false],['alt_f2',false,false]]);
  assert.equal((await f.desktop()).markers,0);
 }finally{await adapter.close();await f.close();await rm(dir,{recursive:true});}
});

// A click that leaves the dashboard terminal focused must never let the desktop
// line run there: that shell would write the marker and fake control.
function misroute(adapter){adapter.clickFrame=async function(canvas){await canvas.page().locator('#terminal-screen .xterm-helper-textarea').focus();};}
test('desktop line is never typed while the dashboard terminal has focus',{timeout:120000},async()=>{
 const f=await fake({terminal_delay_ms:300});const dir=await privateDir('desktop-run-');const adapter=adapterFor({...fast,windowMs:2500});misroute(adapter);
 try{
  const {q}=await request(dir,f);await adapter.setup(q);const page=adapter.pages.operator;
  await adapter.select(page,q);await adapter.terminal(page,q);const checks={};
  await assert.rejects(adapter.desktopControl(page,q,checks),e=>e.code==='DESKTOP_CONTROL_UNOBSERVED'&&/after 3 launch attempts/.test(e.message));
  assert.deepEqual(checks,{desktop_rendered:true});
  assert.deepEqual(adapter.desktopTrace.attempts.map(a=>[a.strategy,!!a.window,a.focused,a.marker]),[['ctrl_alt_t',true,false,false],['dock_terminal',false,null,false],['alt_f2',false,null,false]]);
  assert(!(await page.locator('#terminal-screen').textContent()).includes('printf %s'),'desktop line reached the dashboard terminal');
  assert.equal((await f.desktop()).markers,0);
 }finally{await adapter.close();await f.close();await rm(dir,{recursive:true});}
});

test('a keystroke that reaches the dashboard terminal fails desktop control outright',{timeout:120000},async()=>{
 const f=await fake({terminal_delay_ms:300});const dir=await privateDir('desktop-run-');const adapter=adapterFor();misroute(adapter);
 // Defeat the focus check too: the key observer must still catch the misroute.
 adapter.desktopFocused=async()=>true;
 try{
  const {q}=await request(dir,f);await adapter.setup(q);const page=adapter.pages.operator;
  await adapter.select(page,q);await adapter.terminal(page,q);const checks={};
  await assert.rejects(adapter.desktopControl(page,q,checks),e=>e.code==='DESKTOP_CONTROL_UNOBSERVED'&&/reached the dashboard terminal/.test(e.message));
  assert.deepEqual(checks,{desktop_rendered:true});assert.deepEqual(adapter.desktopTrace.attempts.map(a=>a.marker),[false]);
  assert.equal((await f.desktop()).markers,0);
 }finally{await adapter.close();await f.close();await rm(dir,{recursive:true});}
});

test('each launch attempt checks its own fresh marker path',{timeout:120000},async()=>{
 const f=await fake({inert:true,terminal_delay_ms:300});const dir=await privateDir('desktop-run-');const adapter=adapterFor({...fast,markerMs:1500});const typed=[];
 const type=adapter.typeDesktop.bind(adapter);adapter.typeDesktop=async(page,lines,delay)=>{typed.push(...lines);return type(page,lines,delay);};
 try{
  const {q}=await request(dir,f);await adapter.setup(q);const page=adapter.pages.operator;
  await adapter.select(page,q);await adapter.terminal(page,q);
  await assert.rejects(adapter.desktopControl(page,q,{}),e=>e.code==='DESKTOP_CONTROL_UNOBSERVED');
  const paths=typed.map(l=>/> '(\/tmp\/workflow-control-[0-9a-f]{32})'$/.exec(l)?.[1]).filter(Boolean);
  assert.equal(paths.length,2);assert.notEqual(paths[0],paths[1]);assert(paths.every(p=>!p.includes(q.receipt_id)));
 }finally{await adapter.close();await f.close();await rm(dir,{recursive:true});}
});

test('abandoned work cannot write evidence after a crash',async()=>{
 const adapter=new BrowserAdapter(undefined,admit,fast);adapter.armCrash();adapter.abort('renderer_crash');
 assert.throws(()=>adapter.live(),e=>e.code==='BROWSER_PROCESS_KILLED');assert.throws(()=>{adapter.stage='evidence';},e=>e.code==='BROWSER_PROCESS_KILLED');
 const clean=new BrowserAdapter(undefined,admit,fast);clean.armCrash();clean.live();
});

test('terminal never appears: phase fails closed with stage, error and captures',{timeout:180000},async()=>{
 const f=await fake({terminal:'never'});const dir=await privateDir('desktop-run-');const adapter=adapterFor({...fast,windowMs:2000});
 try{
  const {q,path}=await request(dir,f);await assert.rejects(adapter.phase(path,q.receipt_id),/browser acceptance failed/);
  const record=await json(join(dir,'initial-browser-failure.json'));
  assert.equal(record.stage,'desktop_control');assert.equal(record.classification,'desktop_control_unobserved');
  assert.match(record.error,/desktop control marker not observed after 3 launch attempts/);
  assert.deepEqual(record.desktop.attempts.map(a=>[a.strategy,a.window,a.marker]),[['ctrl_alt_t',false,false],['dock_terminal',false,false],['alt_f2',null,false]]);
  assert.equal(record.desktop.attempts[2].launcher,false);assert.equal(record.renderer_crashes,0);assert.equal(record.crash_source,null);
  for(const [kind,file] of [['screenshot','initial-browser-failure.png'],['framebuffer','initial-desktop-framebuffer.png']]){
   assert.equal(record[kind].file,file);const png=await readFile(join(dir,file));assert.equal(sha(png),record[kind].sha256);assert.equal(png.subarray(1,4).toString(),'PNG');
  }
  assert.deepEqual([record.framebuffer.width,record.framebuffer.height],[1280,800]);assert.deepEqual(record.capture_errors,[]);
  const raw=JSON.stringify(record);assert(!/__Host-shapebox=(?!\[redacted\])/.test(raw)&&!raw.includes('csrf-'),'credential in record');
  await assert.rejects(readFile(q.receipt_path),{code:'ENOENT'});
  assert.deepEqual((await readdir(dir)).filter(n=>n.startsWith('initial-')).sort(),['initial-browser-failure.json','initial-browser-failure.png','initial-browser-progress.json','initial-desktop-framebuffer.png']);
  assert.equal((await json(join(dir,'initial-browser-progress.json'))).stage,'failed');
 }finally{await adapter.close();await f.close();await rm(dir,{recursive:true});}
});

test('renderer crash during the desktop wait fails the phase within seconds',{timeout:180000},async()=>{
 // A 120 s window wait would hang the phase if the crash did not reject it.
 const f=await fake({terminal:'never'});const dir=await privateDir('desktop-run-');const adapter=adapterFor({...fast,windowMs:120000});
 try{
  const {q,path}=await request(dir,f);const phase=adapter.phase(path,q.receipt_id);phase.catch(()=>{});
  await untilStep(adapter,'desktop_terminal_window');
  const cdp=await adapter.contexts.operator.newCDPSession(adapter.pages.operator);const crashed=Date.now();cdp.send('Page.crash').catch(()=>{});
  await assert.rejects(phase,/browser acceptance failed/);const seconds=(Date.now()-crashed)/1000;assert(seconds<10,'failure took '+seconds+' s');
  const record=await json(join(dir,'initial-browser-failure.json'));
  assert.equal(record.stage,'desktop_control');assert.equal(record.step,'desktop_terminal_window');assert.equal(record.classification,'browser_process_killed');
  assert.equal(record.crash_source,'renderer_crash');assert(record.renderer_crashes>=1);assert.match(record.error,/browser process killed \(renderer_crash\)/);
  assert.equal(record.screenshot,null);assert.deepEqual(record.capture_errors,['page unavailable']);
  await assert.rejects(readFile(q.receipt_path),{code:'ENOENT'});assert.equal(adapter.browser,null);
 }finally{await adapter.close();await f.close();await rm(dir,{recursive:true});}
});

test('a crash rejects a hung stage at once and the abandoned work cannot advance',async()=>{
 const dir=await privateDir('desktop-run-');let closed=0;
 try{
  const adapter=new BrowserAdapter(undefined,admit,fast);let resume;
  adapter.setup=async function(){this.browser={async close(){closed++;}};this.stage='desktop_control';this.step='desktop_terminal_window';await new Promise(done=>{resume=done;});this.stage='desktop_renewal';};
  const f={project:hex(),foreign:hex(),machine:hex(),marker:hex(),users:{operator:hex(),viewer:hex(),foreign:hex()},content:Buffer.alloc(1),origin:'https://127.0.0.1:1'};
  const {q,path}=await request(dir,f);const phase=adapter.phase(path,q.receipt_id);phase.catch(()=>{});
  await untilStep(adapter,'desktop_terminal_window',5000);const started=Date.now();adapter.abort('browser_disconnected');
  await assert.rejects(phase,/browser acceptance failed/);assert(Date.now()-started<2000);
  const record=await json(join(dir,'initial-browser-failure.json'));
  assert.deepEqual([record.stage,record.step,record.classification,record.crash_source],['desktop_control','desktop_terminal_window','browser_process_killed','browser_disconnected']);
  assert.equal(closed,1);
  // The hung call returning later cannot move the abandoned phase forward.
  resume();await new Promise(done=>setImmediate(done));assert.equal(adapter.stage,'failed');
 }finally{await rm(dir,{recursive:true});}
});

// Execute the same page functions without a clock delay or an installed guest.
test('viewer and revocation evidence requires an open stream and the matching gateway close',async()=>{
 const adapter=new BrowserAdapter();
 function fixture(code,reason){
  let sends=0,deletes=0;
  class Socket{
   static OPEN=1;
   readyState=1;
   listeners={};
   addEventListener(name,fn){this.listeners[name]=fn;}
   finish(){this.readyState=3;this.listeners.close({code,reason});}
   send(bytes){assert.deepEqual([...bytes],[4,1,0,0,0,0,0,65]);sends++;this.finish();}
   close(){this.finish();}
  }
  const scope={WebSocket:Socket};
  scope.window=scope;
  runInNewContext('('+socketObserver.toString()+')()',scope);
  const socket=new scope.WebSocket('wss://example.test/desktops/1/attach');
  socket.listeners.open();
  scope.fetch=async path=>{
   if(path==='/v1/session')return {status:200,json:async()=>({csrf:'fixture'})};
   deletes++;socket.finish();return {status:200,json:async()=>({})};
  };
  const page={
   evaluate:(fn,arg)=>runInNewContext('('+fn.toString()+')(arg)',{...scope,arg}),
   waitForFunction:(fn,arg)=>assert(page.evaluate(fn,arg)),
  };
  const revoke=async()=>{
   await adapter.api(page,'/desktops/1','DELETE',{},0);
   await adapter.checkDesktopClose(page,0,'revoked');
  };
  return {page,socket,revoke,counts:()=>[sends,deletes]};
 }
 for(const [code,reason] of [[1006,''],[4001,'idle_timeout'],[4003,'invalid'],[4403,'invalid']]){
  await assert.rejects(adapter.probeViewer(fixture(code,reason).page,0),/unexpected desktop closure/);
  await assert.rejects(fixture(code,reason).revoke(),/unexpected desktop closure/);
 }
 await assert.rejects(fixture(4003,'relay_ended').revoke(),/unexpected desktop closure/);
 await assert.rejects(adapter.probeViewer(fixture(4403,'revoked').page,0),/unexpected desktop closure/);
 for(const early of [s=>{s.readyState=2;},s=>s.finish(),s=>s.close()]){
  const view=fixture(4003,'relay_ended'),control=fixture(4403,'revoked');
  early(view.socket);early(control.socket);
  await assert.rejects(adapter.probeViewer(view.page,0),/closed before viewer input/);
  await assert.rejects(control.revoke(),/closed before revoke/);
  assert.deepEqual(view.counts(),[0,0]);assert.deepEqual(control.counts(),[0,0]);
 }
 await adapter.probeViewer(fixture(4003,'relay_ended').page,0);
 await fixture(4403,'revoked').revoke();
});

// The control plane grants one live desktop attachment per machine across every
// session and mode (internal/machines/desktop_ticket.go); the fake enforces it,
// with the product's 2 unconsumed tickets per desktop session and refused
// tickets left unconsumed until they expire. Lab rerun 6 failed here: the
// operator's control stream was still attached when the viewer attached.
const allDesktopChecks=['control_input','desktop_rendered','disconnect_closed','firefox_launched','reconnected_stream_active','renewed_over_40_seconds','revocation_closed','viewer_input_refused','viewer_rendered'];
async function desktopStages(desktop,timing,before=async()=>{}){
 const f=await fake({terminal_delay_ms:300,...desktop});const dir=await privateDir('desktop-run-');const adapter=adapterFor({...fast,...timing});
 try{
  const {q}=await request(dir,f);await adapter.setup(q);const page=adapter.pages.operator;
  await adapter.select(page,q);await adapter.terminal(page,q);const checks={};await before(f);
  let error=null;const started=Date.now();try{await adapter.desktops(q,checks);}catch(e){error=e;}
  return {checks,error,elapsed:Date.now()-started,attaches:adapter.desktopAttaches,failures:adapter.failures,d:await f.desktop()};
 }finally{await adapter.close();await f.close();await rm(dir,{recursive:true});}
}
const attachLog=r=>r.attaches.map(a=>[a.stage,a.attempts,a.refused.join('|')]);
test('viewer attaches only after the operator releases control and each reattach waits for the release',{timeout:180000},async()=>{
 const r=await desktopStages({release_delay_ms:250},{releaseSettleMs:600,attachRetryMs:1500});
 assert.ifError(r.error);assert.deepEqual(Object.keys(r.checks).sort(),allDesktopChecks);assert(Object.values(r.checks).every(v=>v===true));
 assert.equal(r.d.max_live_attachments,1);assert.equal(r.d.attach_refused,0,'settled reattach was refused');assert.equal(r.d.ticket_quota_refused,0);assert.equal(r.failures,0);
 assert.deepEqual(attachLog(r),[['desktop_control',1,''],['desktop_renewal',1,''],['viewer_gateway_refusal',1,''],['desktop_revocation',1,'']]);
});
test('a release slower than the settle wait: one retry per attach, and the third ticket waits for a refused one to expire',{timeout:240000},async()=>{
 // Release 1.2 s after each close and a 0.3 s settle: every reattach is refused
 // once. The operator's session then holds the reconnect's refused ticket, so
 // the revocation retry would be its third unconsumed ticket: it waits for that
 // ticket to expire (8 s TTL here, 30 s in the product) instead of failing.
 const r=await desktopStages({release_delay_ms:1200,ticket_ttl_ms:8000},{releaseSettleMs:300,attachRetryMs:1500,ticketTtlMs:8000});
 assert.ifError(r.error);assert(Object.values(r.checks).every(v=>v===true)&&Object.keys(r.checks).length===9);
 assert.equal(r.d.max_live_attachments,1);assert.equal(r.d.attach_refused,3);assert.equal(r.d.ticket_quota_refused,0,'retry ran into the ticket quota');assert.equal(r.failures,0,'console errors outside refused attempts');
 assert.deepEqual(attachLog(r),[['desktop_control',1,''],['desktop_renewal',2,'refused'],['viewer_gateway_refusal',2,'refused'],['desktop_revocation',2,'refused']]);
});
test('an upgrade rejection (authorization) is never retried',{timeout:180000},async()=>{
 const r=await desktopStages({view_upgrade_status:403},{releaseSettleMs:600,attachRetryMs:1500});
 assert.match(String(r.error?.message),/desktop attach failed: upgrade_rejected \(not retried\)/);
 assert.deepEqual(attachLog(r).at(-1),['viewer_gateway_refusal',1,'upgrade_rejected']);assert.equal(r.checks.viewer_rendered,undefined);
});
test('a refused first attach (nothing of this run to release) is never retried',{timeout:180000},async()=>{
 const r=await desktopStages({},{releaseSettleMs:600,attachRetryMs:1500},async f=>assert.deepEqual(await f.command('hold'),{ok:'hold'}));
 assert.match(String(r.error?.message),/refused with no earlier attachment to release \(not retried\)/);
 assert.deepEqual(attachLog(r),[['desktop_control',1,'refused']]);assert.equal(r.d.attach_refused,1);assert.deepEqual(r.checks,{});
});

// Opt in with both Playwright browsers installed. The fixture simulates the
// guest Firefox process independently of the browser driving the dashboard.
if(process.env.SHAPEBOX_DESKTOP_LIFECYCLE==='1')for(const engine of ['firefox','chromium']){
 test(engine+' synthetic desktop lifecycle',{timeout:360000},async t=>{
  const f=await fake({terminal_delay_ms:300,release_delay_ms:250});
  const dir=await privateDir('desktop-run-');
  const adapter=adapterFor({...fast,releaseSettleMs:600,attachRetryMs:1500},engine);
  try{
   const {q,path}=await request(dir,f);
   for(const phase of ['initial','cold_restart','deleted']){
    if(phase!=='initial'){
     const action=phase==='cold_restart'?'stop':'delete',nonce=hex();
     assert.deepEqual(await adapter.beforeLifecycle(action,nonce),{receipt_id:nonce,completed:true});
     assert.deepEqual(await f.command(action),{ok:action});
     if(action==='stop')assert.deepEqual(await f.command('start'),{ok:'start',generation:2});
     Object.assign(q,{phase,generation:2,receipt_id:hex(),required_checks:[...requiredChecks(phase)],receipt_path:join(dir,phase+'-receipt.json')});
     await writeFile(path,JSON.stringify(q),{mode:0o600});
    }
    try{assert.deepEqual(await adapter.phase(path,q.receipt_id),{receipt_id:q.receipt_id,completed:true});}
    catch(error){
     const record=await json(join(dir,phase+'-browser-failure.json')).catch(()=>null);
     if(record)t.diagnostic([record.stage,record.step,record.error].join(' '));
     throw error;
    }
    const checks=Object.fromEntries(q.required_checks.map(name=>[name,true]));
    assert.deepEqual(await json(q.receipt_path),{phase,receipt_id:q.receipt_id,generation:q.generation,project_id:f.project,machine_id:f.machine,checks});
    if(phase==='deleted')continue;
    const evidence=await json(join(dir,phase+'-browser-evidence.json'));
    assert.equal(adapter.browser.browserType().name(),engine);
    assert.equal(evidence.browser_version,adapter.browser.version());
    assert.equal(evidence.foreign_project_id,f.foreign);
    assert.deepEqual(evidence.checks,checks);
    assert.equal(evidence.screenshot_sha256,sha(await readFile(join(dir,phase+'-browser.png'))));
    t.diagnostic(engine+' '+evidence.browser_version+' '+phase+' checks '+q.required_checks.length);
   }
   assert.equal(adapter.browser,null);
   assert.equal((await f.command('stats')).transfers,6);
   const d=await f.desktop();
   assert.equal(d.markers,2);assert.equal(d.max_live_attachments,1);assert.equal(d.lost_keys,0);
  }finally{await adapter.close();await f.close();await rm(dir,{recursive:true});}
 });
}

// Exercise the actual xterm input path. Chromium can drive the browser's IME
// via CDP. Firefox gets a synthetic DOM event sequence for the same edits.
async function compositionInput(page,input,engine){
 const cdp=engine==='chromium'?await page.context().newCDPSession(page):null;
 const update=async(text,first=false)=>{
  if(cdp)return cdp.send('Input.imeSetComposition',{text,selectionStart:text.length,selectionEnd:text.length});
  await input.evaluate((el,{text,first})=>{
   if(first){
    window.compositionBase=el.value;
    el.dispatchEvent(new CompositionEvent('compositionstart',{bubbles:true,data:''}));
   }
   el.dispatchEvent(new CompositionEvent('compositionupdate',{bubbles:true,data:text}));
   el.value=window.compositionBase+text;
   el.dispatchEvent(new InputEvent('input',{bubbles:true,inputType:'insertCompositionText',data:text,isComposing:true}));
  },{text,first});
 };
 const end=async text=>{
  if(cdp)return text?cdp.send('Input.insertText',{text}):update('');
  await update(text);
  await input.evaluate((el,data)=>el.dispatchEvent(new CompositionEvent('compositionend',{bubbles:true,data})),text);
 };
 return {cdp,update,end};
}
for(const engine of process.env.SHAPEBOX_DESKTOP_LIFECYCLE==='1'?['chromium','firefox']:['chromium']){
 test(engine+' terminal composition commits only final UTF-8 once',{timeout:60000},async t=>{
  const f=await fake({}),dir=await privateDir('terminal-composition-'),adapter=adapterFor(fast,engine);
  try{
   const {q}=await request(dir,f);await adapter.setup(q);
   const page=adapter.pages.operator;await adapter.select(page,q);await adapter.terminal(page,q);
   const input=page.locator('#terminal-screen .xterm-helper-textarea');
   await input.focus();
   await input.evaluate(el=>{
    window.compositions=[];
    for(const name of ['compositionstart','compositionupdate','compositionend'])
     el.addEventListener(name,e=>window.compositions.push({name,data:e.data,trusted:e.isTrusted}));
   });
   const {cdp,update,end}=await compositionInput(page,input,engine);
   // Wait for two independent TTY reads so a queued mutation has a chance
   // to reach the peer. Neither the helper textarea nor local echo is proof.
   const check=async expected=>{
    const target=(await f.command('stats')).terminalReads+2,until=Date.now()+5000;
    while((await f.command('stats')).terminalReads<target){
     assert(Date.now()<until,'terminal polling stopped');await page.waitForTimeout(20);
    }
    const bytes=Buffer.from(expected);
    assert.deepEqual(await f.command('terminal-input'),[{length:bytes.length,sha256:sha(bytes)}]);
   };
   await update('に',true);await update('にほん');await check('');
   await end('日本');await check('日本');
   await update('と',true);await update('とう');await check('日本');
   await end('');await check('日本');
   await update('か',true);await end('家');await check('日本家');
   await page.keyboard.press('x');await check('日本家x');
   await page.waitForFunction(()=>document.querySelector('#terminal-screen .xterm-rows')?.textContent.includes('日本家x'));
   const events=await page.evaluate(()=>window.compositions);
   assert.deepEqual(events.filter(e=>e.name==='compositionend').map(e=>e.data),['日本','','家']);
   assert.equal(events.filter(e=>e.name==='compositionstart').length,3);
   const updates=events.filter(e=>e.name==='compositionupdate');
   for(const candidate of ['に','にほん','と','とう','か'])assert(updates.some(e=>e.data===candidate));
   // Chromium 151 reports untrusted compositionend even for CDP. Check
   // how composition started and changed independently of its outcome.
   assert(events.filter(e=>e.name!=='compositionend').every(e=>e.trusted===!!cdp));
   assert.equal(adapter.failures,0);
   t.diagnostic(engine+' '+adapter.browser.version()+' composition events '+events.length+', trusted '+events.filter(e=>e.trusted).length);
  }finally{await adapter.close();await f.close();await rm(dir,{recursive:true});}
 });
 // Browser monotonic clock only. The output row excludes xterm's local
 // composition overlay and textarea. There is deliberately no latency SLO.
 test(engine+' terminal echo latency after keydown and compositionend',{timeout:60000},async t=>{
  const f=await fake({}),dir=await privateDir('terminal-echo-'),adapter=adapterFor(fast,engine);
  try{
   const {q}=await request(dir,f);await adapter.setup(q);
   const page=adapter.pages.operator;await page.bringToFront();await adapter.select(page,q);await adapter.terminal(page,q);
   const input=page.locator('#terminal-screen .xterm-helper-textarea');
   // The transport can be connected before xterm has painted its first row.
   await page.locator('#terminal-screen .xterm-rows > div').first().waitFor({state:'attached'});
   await input.focus();
   // An offscreen xterm can buffer an echo without rendering any row.
   // Check the product's reveal behavior without scrolling from the test.
   await page.waitForFunction(()=>{
    const row=document.querySelector('#terminal-screen .xterm-rows > div')?.getBoundingClientRect();
    return row&&row.height>0&&row.top>=0&&row.bottom<=innerHeight;
   },null,{timeout:5000});
   const {update,end}=await compositionInput(page,input,engine);
   let line='';
   const sample=async(text,compose,hold=false)=>{
    if(hold)await f.command('hold-echo');
    if(compose)await update('か',true);
    line+=text;
    await input.evaluate((el,{line,text,compose})=>{
     const screen=document.querySelector('#terminal-screen');
     const echoed=()=>screen.querySelector('.xterm-rows')?.textContent.includes(line);
     if(!screen||echoed())throw Error('missing rows or stale echo');
     window.echoMs=null;
     el.addEventListener(compose?'compositionend':'keydown',event=>{
      const start=performance.now();
      if((compose?event.data:event.key)!==text||echoed())throw Error('unexpected input or premature echo');
      const observer=new MutationObserver(()=>{
       if(!echoed())return;
       window.echoMs=performance.now()-start;
       observer.disconnect();
      });
      observer.observe(screen,{childList:true,subtree:true,characterData:true});
     },{capture:true,once:true});
    },{line,text,compose});
    if(compose)await end(text);else await page.keyboard.press(text);
    const bytes=Buffer.from(line);
    if(hold){
     // The peer has the committed bytes, but two further read polls must
     // leave the measurement pending until it actually sends those bytes.
     const until=Date.now()+5000;
     while((await f.command('terminal-input'))[0]?.length===0){
      assert(Date.now()<until,'peer did not receive committed bytes');await page.waitForTimeout(20);
     }
     assert.deepEqual(await f.command('terminal-input'),[{length:bytes.length,sha256:sha(bytes)}]);
     const target=(await f.command('stats')).terminalReads+2;
     while((await f.command('stats')).terminalReads<target){
      assert(Date.now()<until,'terminal polling stopped');await page.waitForTimeout(20);
     }
     assert.equal(await page.evaluate(()=>window.echoMs),null);
     await f.command('release-echo');
    }
    await page.waitForFunction(()=>window.echoMs!==null,null,{timeout:5000});
    const ms=await page.evaluate(()=>window.echoMs);
    assert(Number.isFinite(ms)&&ms>=0);
    assert.deepEqual(await f.command('terminal-input'),[{length:bytes.length,sha256:sha(bytes)}]);
    return ms;
   };
   await sample('家',true,true);
   const keydown=[],compositionend=[];
   for(const key of 'abcdefghijklmnopqrst'){
    keydown.push(await sample(key,false));
    compositionend.push(await sample('家',true));
   }
   for(const [event,times] of Object.entries({keydown,compositionend})){
    assert.equal(times.length,20);
    times.sort((a,b)=>a-b);
    t.diagnostic(engine+' '+adapter.browser.version()+' '+event+' to echoed row ms n=20 p50='+times[9].toFixed(1)+' p95='+times[18].toFixed(1)+' max='+times[19].toFixed(1));
   }
   assert.equal(adapter.failures,0);
  }finally{await adapter.close();await f.close();await rm(dir,{recursive:true});}
 });
}

// Exercise the dashboard's seven-second timer, without the workflow adapter's
// explicit reconnect. Browser processes are independent so the first can exit
// while the viewer is still alive and waiting for the machine-wide slot.
for(const engine of process.env.SHAPEBOX_DESKTOP_LIFECYCLE==='1'?['chromium','firefox']:['chromium']){
 test(engine+' desktop busy retry after browser teardown',{timeout:90000},async t=>{
  const f=await fake({typed_busy:true,release_delay_ms:250});
  const dir=await privateDir('desktop-retry-');
  const owner=adapterFor(fast,engine),viewer=adapterFor(fast,engine);
  try{
   const {q}=await request(dir,f);
   await owner.setup(q);
   const control=owner.pages.operator;
   await owner.select(control,q);
   await owner.connectDesktop(control,q,'control');
   await viewer.setup(q);
   const page=viewer.pages.viewer;
   await viewer.select(page,q);
   const tickets=[];
   let busyErrors=0;
   page.on('console',message=>{
    if(message.type()==='error'&&message.text()==='Failed when connecting: Connection closed (code: 4409, reason: attachment_busy)')busyErrors++;
   });
   page.on('request',request=>{
    if(request.method()==='POST'&&request.url().endsWith('/tickets'))tickets.push(request.url());
   });
   const status=page.locator('#desktop-status');
   for(let attempt=0;attempt<2;attempt++){
    await viewer.row(page,q).getByRole('button',{name:'View desktop',exact:true}).click();
    await page.locator('#desktop-connect').click();
    await status.filter({hasText:'Retrying once in 7 seconds'}).waitFor();
    assert.equal(tickets.length,attempt+1);
    assert.deepEqual(await f.command('attachments'),{live:1,streams:1});
    if(attempt===0)await page.locator('#desktop-dismiss').click();
   }
   assert.notEqual(tickets[0],tickets[1],'a dismissed desktop must not be reused');
   await owner.close();
   assert.equal(owner.browser,null);
   await status.filter({hasText:'Connected in view-only mode.'}).waitFor();
   await page.locator('#desktop-screen canvas').waitFor();
   await page.waitForFunction(()=>window.__workflowSockets.at(-1)?.messages>=5);
   const sockets=await page.evaluate(()=>window.__workflowSockets.map(s=>({
    code:s.closeCode??null,opened:s.opened,closed:s.closed,openedAt:s.openedAt,closedAt:s.closedAt,
   })));
   assert.deepEqual(sockets.map(s=>[s.code,s.opened,s.closed]),[[4409,true,true],[4409,true,true],[null,true,false]]);
   assert(sockets[2].openedAt-sockets[1].closedAt>=6900,'desktop retry fired too early');
   assert.deepEqual(tickets,[tickets[0],tickets[1],tickets[1]],'only the current panel can retry');
   assert.deepEqual(await f.command('attachments'),{live:1,streams:1});
   await page.locator('#desktop-close').click();
   await viewer.closedSocket(page,2);
   await status.filter({hasText:'Desktop access closed'}).waitFor();
   // The socket may close before the gateway finishes releasing its slot.
   const deadline=Date.now()+3000;
   let remaining=await f.command('attachments');
   while(remaining.live&&Date.now()<deadline){
    await new Promise(resolve=>setTimeout(resolve,50));
    remaining=await f.command('attachments');
   }
   assert.deepEqual(remaining,{live:0,streams:0});
   const d=await f.desktop();
   assert.equal(d.attach_refused,2);
   assert.equal(d.max_live_attachments,1);
   assert.equal(d.ticket_quota_refused+d.session_quota_refused,0);
   assert.equal(owner.crashes+viewer.crashes,0);
   assert.equal(busyErrors,2,'expected one noVNC refusal per busy socket');
   assert.equal(owner.failures+viewer.failures,busyErrors,'unexpected dashboard error');
   t.diagnostic(engine+' '+viewer.browser.version()+' retry delay '+(sockets[2].openedAt-sockets[1].closedAt)+' ms');
  }finally{await owner.close();await viewer.close();await f.close();await rm(dir,{recursive:true});}
 });
}

// The memory probe server is pinned. Keep its dashboard, terminal and RFB
// traffic intact and add A2 semantics on a disposable loopback TLS listener.
// This exercises native Chromium WebSockets, including the actual close frame.
async function membershipFixture(f,surface,role){
 const cert=await readFile(join(f.dir,'cert.pem')),key=await readFile(join(f.dir,'key.pem'));
 const base='/v1/projects/'+f.project+'/machines/'+f.machine+'/'+surface+'s';
 const upstream=req=>https.request(f.origin,{
  ca:cert,path:req.url,headers:req.headers,method:req.method,agent:false
 });
 const tickets=[];
 let sessionPath,stream,removed=false;
 const server=https.createServer({cert,key},(req,res)=>{
  function reply(status,body){
   res.writeHead(status,{'content-type':'application/json'});
   res.end(JSON.stringify(body));
  }
  if(removed&&req.url==='/v1/projects')return reply(200,{projects:[]});
  if(sessionPath&&req.url===sessionPath+'/tickets'&&req.method==='POST'){
   tickets.push({removed,csrf:req.headers['x-csrf-token']});
   if(removed){
    const expected=surface==='terminal'?'{"mode":"control"}':'{}';
    let body='';
    req.on('data',chunk=>{body+=chunk;if(body.length>128)req.destroy();});
    req.on('end',()=>{
     if(req.headers.cookie!=='__Host-shapebox='+role||req.headers['x-csrf-token']!=='csrf-'+role||
        req.headers.origin!=='https://127.0.0.1:'+server.address().port||body!==expected){
      reply(400,{error:'invalid_request'});return;
     }
     reply(403,{error:'unauthorized'});
    });
    return;
   }
  }
  const proxy=upstream(req);
  proxy.on('error',()=>res.destroy());
  proxy.on('response',async response=>{
   if(req.method!=='POST'||req.url!==base||![201,202].includes(response.statusCode)){
    res.writeHead(response.statusCode,response.headers);response.pipe(res);return;
   }
   // The memory probe only needs a terminal id and answers 201. Model the
   // product's fresh 202 envelope and bind the actual session id in both cases.
   let body='';
   for await(const chunk of response)body+=chunk;
   const admission=JSON.parse(body),session=admission[surface];
   sessionPath=base+'/'+session.id;
   session.user_id=f.users[role];
   if(surface==='terminal')Object.assign(session,{project_id:f.project,machine_id:f.machine,machine_generation:1});
   else session.discovery.machine_generation=1;
   reply(202,{...admission,replayed:false});
  });
  req.pipe(proxy);
 });
 server.on('upgrade',(req,client,head)=>{
  client.on('error',()=>{});
  if(removed||stream||!sessionPath||req.url!==sessionPath+'/attach')return client.destroy();
  const proxy=upstream(req);
  proxy.on('error',()=>client.destroy());
  proxy.on('response',response=>{response.resume();client.destroy();});
  proxy.on('upgrade',(response,peer,first)=>{
   const headers=Object.entries(response.headers).map(([k,v])=>k+': '+v);
   client.write(['HTTP/1.1 101 Switching Protocols',...headers,'',''].join('\r\n'));
   peer.on('error',()=>client.destroy());
   client.on('close',()=>peer.destroy());
   if(head.length)peer.write(head);
   client.pipe(peer);
   // Only forward complete, unmasked server frames so a synthetic close
   // cannot interrupt a multi-packet framebuffer update.
   const pending=Buffer.alloc(5*1024*1024); // 1280x800 RGBA plus framing
   let used=0;
   function forward(chunk){
    if(removed)return;
    if(used+chunk.length>pending.length)return client.destroy();
    used+=chunk.copy(pending,used);
    while(used>=2){
     const n=pending[1]&127,header=n===127?10:n===126?4:2;
     if(used<header)return;
     const size=header+(n===127?Number(pending.readBigUInt64BE(2)):n===126?pending.readUInt16BE(2):n);
     if(used<size)return;
     client.write(Buffer.from(pending.subarray(0,size)));
     pending.copyWithin(0,size,used);used-=size;
    }
   }
   forward(first);peer.on('data',forward);
   stream=client;
  });
  proxy.end();
 });
 await new Promise((resolve,reject)=>server.once('error',reject).listen(0,'127.0.0.1',resolve));
 return {
  origin:'https://127.0.0.1:'+server.address().port,tickets,
  remove(target){
   assert.deepEqual(target,{project_id:f.project,user_id:f.users[role],expected_role:role});
   assert(stream&&!stream.destroyed&&!removed);
   removed=true;
   const created_at=new Date().toISOString();
   const reason=Buffer.from('unauthorized');
   const header=Buffer.from([0x88,2+reason.length,0,0]);header.writeUInt16BE(4401,2);
   stream.end(Buffer.concat([header,reason]));
   return {id:hex(),project_id:f.project,user_id:f.users[role],action:'member.remove',created_at};
  },
  async close(){
   stream?.destroy();
   await new Promise(done=>{server.close(done);server.closeAllConnections();});
  }
 };
}

for(const [surface,role,button] of [['terminal','operator','Terminal'],['desktop','viewer','View desktop']]){
 test('Chromium A2 membership removal on the dashboard '+surface,{timeout:90000},async()=>{
  const f=await fake({}),dir=await privateDir('a2-browser-'),adapter=adapterFor();
  let fixture;
  try{
   fixture=await membershipFixture(f,surface,role);
   const {q}=await request(dir,{...f,origin:fixture.origin});
   await adapter.setup(q);
   const page=adapter.pages[role];
   await adapter.select(page,q);
   await adapter.row(page,q).getByRole('button',{name:button,exact:true}).click();
   const proof=await observeMembershipRemoval(page,{
    origin:q.origin,project_id:q.project_id,machine_id:q.machine_id,generation:q.generation,
    user_id:f.users[role],surface,receipt_id:q.receipt_id,clock_error_ms:1
   },fixture.remove);
   assert.equal(proof.surface,surface);
   assert.equal(proof.mode,surface==='terminal'?'control':'view');
   assert.equal(proof.same_login,true);
   assert.equal(proof.close_code,4401);
   assert.equal(proof.reason,'unauthorized');
   assert.equal(proof.ticket_status,403);
   assert.equal(proof.clock_error_ms,1);
   assert.equal(Date.parse(proof.started_at)+proof.invocation_to_close_ms,
    Date.parse(proof.receipt_at)+proof.receipt_to_close_ms);
   assert.deepEqual(fixture.tickets,[false,true].map(removed=>({removed,csrf:'csrf-'+role})));
   assert.equal(adapter.crashes,0);
  }finally{await adapter.close();await fixture?.close();await f.close();await rm(dir,{recursive:true});}
 });
}

// Exercise the document-bound login checks in Chromium. HTTP replies come
// from the loopback fake. Upgrade rows are synthetic inputs to the comparator.
// This does not qualify installed resources or WebSocket denials.
test('Chromium A1 binds foreign captures to the same login and document',{timeout:90000},async()=>{
 const f=await fake({}),dir=await privateDir('a1-browser-'),adapter=adapterFor();
 try{
  const {q}=await request(dir,f);
  await adapter.setup(q);
  const page=adapter.pages.foreign;
  const resources=machine=>({machine,terminal:hex(),desktop:hex(),file:hex(),preview:hex(),exec:hex(),job:hex()});
  const scope={origin:f.origin,receipt_id:q.receipt_id,generation:q.generation,
   project_id:f.project,foreign_project_id:f.foreign,user_id:f.users.operator,
   foreign_user_id:f.users.foreign,known:resources(f.machine),unknown:resources(hex())};
  const errors={'shapebox-terminal-v1':'terminal_denied','shapebox-desktop-v1':'desktop_denied',
   'shapebox-file-stream-v2':'file_transfer_denied'};
  let captures=0;
  async function capture(current,route){
   assert.equal(current,page);
   const {path,method,protocol}=route;
   const reply=protocol?{status:403,content_type:'application/json',body:JSON.stringify({error:errors[protocol]})}:
    await current.evaluate(async({path,method})=>{
     const options={method,credentials:'same-origin',redirect:'error'};
     if(method==='POST'){
      const {csrf}=await (await fetch('/v1/session')).json();
      options.headers={'Content-Type':'application/json','X-CSRF-Token':csrf};
      options.body=JSON.stringify(path.includes('/terminals/')?{mode:'control'}:{});
     }
     const response=await fetch(path,options);
     return {status:response.status,content_type:response.headers.get('content-type'),body:await response.text()};
    },route);
   captures++;
   return {...route,...reply,origin:f.origin,receipt_id:q.receipt_id,generation:q.generation,
    foreign_project_id:f.foreign,user_id:f.users.foreign,opened:false};
  }
  const proof=await observeA1Denials(page,scope,capture);
  assert.equal(captures,28);
  assert.equal(Object.keys(proof.statuses).length,14);
  assert.deepEqual(proof.statuses.machine,{foreign:403,unknown:403});
  assert(!JSON.stringify(proof).includes('csrf-foreign'));

  const refused={message:'A1 denial comparison failed'};
  captures=0;
  await assert.rejects(observeA1Denials(adapter.pages.operator,scope,()=>{captures++;}),refused);
  assert.equal(captures,0);
  // Replace only the named endpoint after a real foreign response. Keep
  // the user ID stable when rotating CSRF to exercise session continuity.
  for(const [path,json,contentType] of [
   ['/v1/projects',{projects:[{id:f.foreign}]},'text/plain'],
   ['/v1/session',{user:{id:f.users.foreign,platform_admin:false},csrf:'rotated'}],
   ['/v1/projects',{projects:[]}],
   ['/v1/projects',{projects:[{id:f.foreign},{id:f.project}]}]
  ]){
   let served=false;
   captures=0;
   const url=f.origin+path;
   const handler=async route=>{served=true;await route.fulfill(contentType?{body:JSON.stringify(json),contentType}:{json});};
   try{
    await assert.rejects(observeA1Denials(page,scope,async(current,route)=>{
     const row=await capture(current,route);
     await current.route(url,handler);
     return row;
    }),refused);
    assert.equal(served,true);
    assert.equal(captures,1);
   }finally{await page.unroute(url,handler);}
  }
  captures=0;
  let reloaded=false;
  await assert.rejects(observeA1Denials(page,scope,async(current,route)=>{
   const row=await capture(current,route);
   await current.reload();
   reloaded=true;
   return row;
  }),refused);
  assert.equal(reloaded,true);
  assert.equal(captures,1);
  assert.equal(adapter.crashes,0);
 }finally{await adapter.close();await f.close();await rm(dir,{recursive:true});}
});
