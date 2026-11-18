// Desktop control readiness, failure diagnostics and crash handling.
// Chromium tests drive the shipped dashboard and vendored noVNC against
// m3_browser_executor/memory_probe_fake.mjs, a loopback synthetic control plane
// whose desktop models the actual Xfce image (no Alt+F2 launcher). Not guest or
// M3 acceptance; the Docker measurement is m3_browser_executor/memory_probe.py.
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawn,spawnSync} from 'node:child_process';
import {createInterface} from 'node:readline';
import {createHash,randomBytes} from 'node:crypto';
import {mkdtemp,realpath,chmod,writeFile,readFile,readdir,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {loadBrowser} from './snapshot_recovery_browser.mjs';
import {BrowserAdapter,requiredChecks,changedCells,noiseMask,largestRegion,regionBox,sanitizeError,failureClassification,desktopTiming,launchStrategies,dockTerminal} from './persistent_workflow_browser.mjs';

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
 const text=sanitizeError(Object.assign(Error(`page.evaluate: Cookie: __Host-agents-cloud=${ticket}; {"ticket":"${ticket}","csrf":"csrf-operator"} password=hunter2 receipt ${id} digest ${'a'.repeat(64)}\n\u001b[31mline2\u001b[0m\n3\n4\n5\n6\n7\n8\n9`),{name:'TimeoutError'}));
 assert(!text.includes(ticket)&&!text.includes('hunter2')&&!text.includes('csrf-operator'),text);
 assert(text.startsWith('TimeoutError: page.evaluate: Cookie: [redacted];')&&text.includes(id)&&text.includes('a'.repeat(64))&&text.includes('line2')&&!text.includes('\u001b'));
 assert.equal(text.split('\n').length,8);assert(sanitizeError(Error('x'.repeat(5000)+' y')).length<=603);
 assert.equal(sanitizeError('plain'),'plain');
 assert.equal(failureClassification(Object.assign(Error('x'),{code:'DESKTOP_CONTROL_UNOBSERVED'}),0),'desktop_control_unobserved');
 assert.equal(failureClassification(Object.assign(Error('x'),{code:'BROWSER_PROCESS_KILLED'}),0),'browser_process_killed');
});

async function privateDir(prefix){const dir=await realpath(await mkdtemp(join(tmpdir(),prefix)));await chmod(dir,0o700);return dir;}
async function request(dir,f,phase='initial'){
 const q={phase,generation:1,project_id:f.project,foreign_project_id:f.foreign,machine_id:f.machine,receipt_id:hex(),marker:f.marker,origin:f.origin,ca_file:join(dir,'ca.pem'),file_sha256:sha(f.content),file_bytes:65536,file_name:'workflow-'+f.marker,data_path:'/data/workflow-'+f.marker,package:'hello',package_version:'2.10-3build1',profiles:Object.fromEntries(['operator','viewer','foreign'].map(r=>[r,{user_id:f.users[r],state_dir:'/private/'+r}])),required_checks:[...requiredChecks(phase)],receipt_path:join(dir,phase+'-receipt.json')};
 const path=join(dir,phase+'.json');await writeFile(path,JSON.stringify(q),{mode:0o600});return {q,path};
}
async function fake(desktop){
 const dir=await privateDir('desktop-fake-'),key=join(dir,'key.pem'),cert=join(dir,'cert.pem');
 assert.equal(spawnSync('openssl',['req','-x509','-newkey','rsa:2048','-nodes','-keyout',key,'-out',cert,'-days','1','-subj','/CN=127.0.0.1','-addext','subjectAltName=IP:127.0.0.1'],{stdio:'ignore'}).status,0);
 const f={dir,project:hex(),foreign:hex(),machine:hex(),marker:hex(),users:{operator:hex(),viewer:hex(),foreign:hex()},content:randomBytes(65536)};
 await writeFile(join(dir,'fake.json'),JSON.stringify({project:f.project,foreign:f.foreign,machine:f.machine,template:hex(),node:hex(),users:f.users,fb:{w:1280,h:800},file_name:'workflow-'+f.marker,file_hex:f.content.toString('hex'),desktop}));
 const child=spawn(process.execPath,[new URL('./m3_browser_executor/memory_probe_fake.mjs',import.meta.url).pathname,key,cert,'0',join(dir,'fake.json')],{stdio:['pipe','pipe','inherit']});
 const lines=createInterface({input:child.stdout})[Symbol.asyncIterator]();
 const port=JSON.parse((await lines.next()).value).listening;f.origin='https://127.0.0.1:'+port;
 f.command=async line=>{child.stdin.write(line+'\n');return JSON.parse((await lines.next()).value);};f.desktop=()=>f.command('desktop');
 f.close=async()=>{child.kill();await new Promise(done=>child.once('exit',done));await rm(dir,{recursive:true});};
 return f;
}
// Test-only setup: the throwaway fixture certificate is accepted here, and only
// here. Production setup() never passes context options (see the integration test).
function adapterFor(timing=fast){
 const adapter=new BrowserAdapter(undefined,admit,timing);
 adapter.setup=async function(q){const {chromium}=await loadBrowser();this.attach(await chromium.launch({headless:true}));for(const role of ['operator','viewer','foreign'])await this.openRole(q,role,role,{ignoreHTTPSErrors:true});};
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
  const raw=JSON.stringify(record);assert(!/__Host-agents-cloud=(?!\[redacted\])/.test(raw)&&!raw.includes('csrf-'),'credential in record');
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
