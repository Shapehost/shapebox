// Memory admission, kill-surviving diagnostics and the private-CA upgrade probe.
// The Docker measurement of the real executor is m3_browser_executor/memory_probe.py.
import test from 'node:test';
import assert from 'node:assert/strict';
import https from 'node:https';
import {spawnSync} from 'node:child_process';
import {mkdtemp,realpath,chmod,writeFile,readFile,readdir,symlink,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {BrowserAdapter,memorySnapshot,memoryAdmission,failureClassification,requireDeniedUpgrade,requiredChecks,executorCapMiB,hostReserveMiB} from './persistent_workflow_browser.mjs';

const hex=c=>c.repeat(32),MiB=1048576;
const files=values=>async path=>{if(!(path in values))throw Object.assign(Error('missing'),{code:'ENOENT'});return values[path];};
const meminfo=available=>`MemTotal:        3998720 kB\nMemFree:          100000 kB\nMemAvailable:    ${available*1024} kB\n`;
const container=(available,current,max=String(768*MiB))=>files({'/proc/meminfo':meminfo(available),'/sys/fs/cgroup/memory.current':String(current*MiB)+'\n','/sys/fs/cgroup/memory.peak':String((current+5)*MiB)+'\n','/sys/fs/cgroup/memory.max':max+'\n','/sys/fs/cgroup/memory.events':'low 0\nhigh 0\nmax 0\noom 0\noom_kill 2\noom_group_kill 0\n','/proc/pressure/memory':'some avg10=69.27 avg60=21.64 avg300=8.49 total=1\nfull avg10=61.18 avg60=19.28 avg300=7.39 total=1\n'});

test('memory snapshot reads VM meminfo and the container cgroup; absent files are null',async()=>{
 assert.deepEqual(await memorySnapshot(container(341,120)),{host_available_mib:341,host_total_mib:3905,host_pressure_full_avg10:61.18,container_current_mib:120,container_peak_mib:125,container_max_mib:768,container_oom:0,container_oom_kill:2});
 const uncapped=await memorySnapshot(container(2000,10,'max'));assert.equal(uncapped.container_max_mib,null);
 assert.deepEqual(Object.values(await memorySnapshot(files({}))),Array(8).fill(null));
});

test('admission requires the VM to fund the container cap plus a reserve',()=>{
 assert.equal(executorCapMiB,768);assert.equal(hostReserveMiB,256);
 // Fresh executor (node only): needs 768-100+256 = 924 MiB available in the VM.
 assert.deepEqual(memoryAdmission({host_available_mib:924,container_current_mib:100,container_max_mib:768}),{checked:true,admitted:true,required_mib:924,available_mib:924});
 assert.equal(memoryAdmission({host_available_mib:923,container_current_mib:100,container_max_mib:768}).admitted,false);
 // The 18 November VM state (available 341 MiB) is refused before Chromium starts.
 assert.equal(memoryAdmission({host_available_mib:341,container_current_mib:30,container_max_mib:768}).admitted,false);
 // A resident browser needs only its remaining growth plus the reserve.
 assert.equal(memoryAdmission({host_available_mib:500,container_current_mib:600,container_max_mib:768}).admitted,true);
 // Uncapped cgroup: assume the executor cap. Unreadable meminfo refuses (fail closed).
 assert.equal(memoryAdmission({host_available_mib:1000,container_current_mib:null,container_max_mib:null}).required_mib,768+256);
 assert.deepEqual(memoryAdmission({host_available_mib:null}),{checked:false,admitted:false});
 assert.deepEqual(memoryAdmission(undefined),{checked:false,admitted:false});
});

test('failure classification names memory refusal and killed browser processes',()=>{
 assert.equal(failureClassification(Object.assign(Error('x'),{code:'HOST_MEMORY_UNAVAILABLE'}),3),'host_memory_unavailable');
 assert.equal(failureClassification(Object.assign(Error('Target crashed'),{name:'TimeoutError'}),1),'browser_process_killed');
 assert.equal(failureClassification(Object.assign(Error('x'),{name:'TimeoutError'}),0),'browser_timeout');
 assert.equal(failureClassification(Error('x'),0),'browser_check_failed');
});

async function run(){const dir=await realpath(await mkdtemp(join(tmpdir(),'workflow-memory-')));await chmod(dir,0o700);return dir;}
async function request(dir,phase='initial',generation=1){
 const receipt=hex(phase==='initial'?'d':phase==='cold_restart'?'e':'f');
 const q={phase,generation,project_id:hex('a'),foreign_project_id:hex('b'),machine_id:hex('c'),receipt_id:receipt,marker:hex('1'),origin:'https://127.0.0.1:18443',ca_file:join(dir,'ca.pem'),file_sha256:'a'.repeat(64),file_bytes:65536,file_name:'workflow-'+hex('1'),data_path:'/data/workflow-'+hex('1'),package:'hello',package_version:'2.10-3build1',profiles:{operator:{user_id:hex('2'),state_dir:'/private/operator'},viewer:{user_id:hex('3'),state_dir:'/private/viewer'},foreign:{user_id:hex('4'),state_dir:'/private/foreign'}},required_checks:[...requiredChecks(phase)],receipt_path:join(dir,phase+'-receipt.json')};
 const path=join(dir,phase+'.json');await writeFile(path,JSON.stringify(q),{mode:0o600});return {q,path};
}
const json=async path=>JSON.parse(await readFile(path,'utf8'));

test('starved VM is refused before Chromium launches, with a recorded classification',async()=>{
 const dir=await run();let launched=0;
 try{
  const adapter=new BrowserAdapter(async()=>{launched++;throw Error('must not load Playwright');},()=>memorySnapshot(container(341,30)));
  const {path}=await request(dir);await assert.rejects(adapter.phase(path,hex('d')),/browser acceptance failed/);
  assert.equal(launched,0);
  const failure=await json(join(dir,'initial-browser-failure.json'));
  assert.equal(failure.stage,'memory_admission');assert.equal(failure.classification,'host_memory_unavailable');assert.equal(failure.memory.host_available_mib,341);
  const progress=await json(join(dir,'initial-browser-progress.json'));
  assert.equal(progress.stage,'failed');assert.deepEqual(progress.admission,{checked:true,admitted:false,required_mib:994,available_mib:341});
  assert.deepEqual((await readdir(dir)).sort(),['initial-browser-failure.json','initial-browser-progress.json','initial.json']);
 }finally{await rm(dir,{recursive:true});}
});

test('failure record is on disk before the browser is closed',async()=>{
 const dir=await run();let recordedBeforeClose=null;
 try{
  const adapter=new BrowserAdapter(undefined,()=>memorySnapshot(container(3000,30)));const failure=join(dir,'initial-browser-failure.json');
  adapter.setup=async function(){this.browser={async close(){recordedBeforeClose=await readFile(failure,'utf8').then(()=>true,()=>false);}};this.crashes=1;this.stage='terminal_persistence';throw Error('Target crashed');};
  const {path}=await request(dir);await assert.rejects(adapter.phase(path,hex('d')));
  assert.equal(recordedBeforeClose,true);assert.equal(adapter.browser,null);assert.equal(adapter.ticker,null);
  const record=await json(failure);assert.equal(record.stage,'terminal_persistence');assert.equal(record.classification,'browser_process_killed');assert.equal(record.renderer_crashes,1);
 }finally{await rm(dir,{recursive:true});}
});

test('unreadable VM memory refuses before Chromium launches',async()=>{
 const dir=await run();let launched=0;
 try{
  const adapter=new BrowserAdapter(async()=>{launched++;throw Error('must not load Playwright');},()=>memorySnapshot(files({})));
  const {path}=await request(dir);await assert.rejects(adapter.phase(path,hex('d')),/browser acceptance failed/);
  assert.equal(launched,0);const failure=await json(join(dir,'initial-browser-failure.json'));
  assert.equal(failure.stage,'memory_admission');assert.equal(failure.classification,'host_memory_unavailable');
 }finally{await rm(dir,{recursive:true});}
});

test('a renderer crash fails the phase even when every named check passed',async()=>{
 const dir=await run();let closed=0;
 try{
  const adapter=new BrowserAdapter(undefined,()=>memorySnapshot(container(3000,30)));
  const cold=await request(dir,'cold_restart',2);adapter.previous=cold.q;adapter.browser={async close(){closed++;}};adapter.crashes=1;
  adapter.previousClosed=async(q,checks)=>{checks.lifecycle_stream_closed=true;checks.deleted_machine_attach_denied=true;};
  const {path,q}=await request(dir,'deleted',2);await assert.rejects(adapter.phase(path,hex('f')),/browser acceptance failed/);
  await assert.rejects(readFile(q.receipt_path),{code:'ENOENT'});assert.equal(closed,1);
  assert.equal((await json(join(dir,'deleted-browser-failure.json'))).classification,'browser_process_killed');
 }finally{await rm(dir,{recursive:true});}
});

test('deletion is never refused for memory and closes owned sessions',async()=>{
 const dir=await run();let closed=0;
 try{
  const adapter=new BrowserAdapter(undefined,()=>memorySnapshot(container(10,700)));
  const cold=await request(dir,'cold_restart',2);adapter.previous=cold.q;adapter.browser={async close(){closed++;}};
  adapter.previousClosed=async(q,checks)=>{checks.lifecycle_stream_closed=true;checks.deleted_machine_attach_denied=true;};
  const {path}=await request(dir,'deleted',2);assert.deepEqual(await adapter.phase(path,hex('f')),{receipt_id:hex('f'),completed:true});
  assert.equal(closed,1);assert.equal((await json(join(dir,'deleted-receipt.json'))).checks.executor_owned_sessions_closed,true);
  const progress=await json(join(dir,'deleted-browser-progress.json'));assert.equal(progress.stage,'completed');assert.equal(progress.admission,null);
 }finally{await rm(dir,{recursive:true});}
});

test('progress diagnostics never follow a planted symlink and never fail a phase',async()=>{
 const dir=await run();
 try{
  const victim=join(dir,'victim');await writeFile(victim,'unchanged',{mode:0o600});await symlink(victim,join(dir,'initial-browser-progress.json.tmp'));
  const adapter=new BrowserAdapter(async()=>{throw Error('no browser');},()=>memorySnapshot(container(341,30)));
  const {path}=await request(dir);await assert.rejects(adapter.phase(path,hex('d')),/browser acceptance failed/);
  assert.equal(await readFile(victim,'utf8'),'unchanged');
  assert.equal((await json(join(dir,'initial-browser-failure.json'))).classification,'host_memory_unavailable');
 }finally{await rm(dir,{recursive:true});}
});

async function tlsServer(dir,status,san='IP:127.0.0.1',error='desktop_denied'){
 const body=JSON.stringify({error})+'\n';
 const key=join(dir,'key.pem'),cert=join(dir,'ca.pem');
 assert.equal(spawnSync('openssl',['req','-x509','-newkey','rsa:2048','-nodes','-keyout',key,'-out',cert,'-days','1','-subj','/CN=127.0.0.1','-addext','subjectAltName='+san],{stdio:'ignore'}).status,0);await chmod(cert,0o600);
 const seen=[];const server=https.createServer({key:await readFile(key),cert:await readFile(cert)},(req,res)=>{
  if(req.url==='/v1/session'&&req.headers.cookie==='__Host-shapebox=foreign-cookie'){
   res.end(JSON.stringify({user:{id:hex('4'),platform_admin:false}}));return;
  }
  res.statusCode=404;res.end();
 });
 server.on('upgrade',(req,socket)=>{seen.push({url:req.url,cookie:req.headers.cookie,origin:req.headers.origin,protocol:req.headers['sec-websocket-protocol']});socket.end(status===101?'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n':'HTTP/1.1 '+status+' Forbidden\r\nContent-Length: '+body.length+'\r\nConnection: close\r\n\r\n'+body);});
 await new Promise(done=>server.listen(0,'127.0.0.1',done));
 return {seen,cert,origin:'https://127.0.0.1:'+server.address().port,close:()=>new Promise(done=>server.close(done))};
}

test('cross-project upgrade probe trusts only the supplied CA and requires an authorization denial',async()=>{
 const dir=await run();const s=await tlsServer(dir,403),other=await run();
 try{
  const q={origin:s.origin,ca_file:s.cert};
  await requireDeniedUpgrade(q,'foreign-cookie','/v1/projects/p/machines/m/desktops/d/attach','desktop');
  assert.deepEqual(s.seen,[{url:'/v1/projects/p/machines/m/desktops/d/attach',cookie:'__Host-shapebox=foreign-cookie',origin:s.origin,protocol:'shapebox-desktop-v1'}]);
  // A different CA is not trusted; there is no fallback to skipping verification.
  const wrong=join(other,'ca.pem');assert.equal(spawnSync('openssl',['req','-x509','-newkey','rsa:2048','-nodes','-keyout',join(other,'k'),'-out',wrong,'-days','1','-subj','/CN=other'],{stdio:'ignore'}).status,0);await chmod(wrong,0o600);
  await assert.rejects(requireDeniedUpgrade({origin:s.origin,ca_file:wrong},'c','/attach','desktop'),e=>/certificate|self-signed|verify/i.test(String(e)));
  // The process-wide NODE_TLS_REJECT_UNAUTHORIZED=0 escape hatch is not honoured.
  const saved=process.env.NODE_TLS_REJECT_UNAUTHORIZED;process.env.NODE_TLS_REJECT_UNAUTHORIZED='0';
  try{await assert.rejects(requireDeniedUpgrade({origin:s.origin,ca_file:wrong},'c','/attach','desktop'),e=>/certificate|self-signed|verify/i.test(String(e)));}
  finally{if(saved===undefined)delete process.env.NODE_TLS_REJECT_UNAUTHORIZED;else process.env.NODE_TLS_REJECT_UNAUTHORIZED=saved;}
 }finally{await s.close();await rm(dir,{recursive:true});await rm(other,{recursive:true});}
 const dir2=await run();const open=await tlsServer(dir2,101);
 try{await assert.rejects(requireDeniedUpgrade({origin:open.origin,ca_file:open.cert},'c','/attach','desktop'),/unexpected WebSocket upgrade/);}finally{await open.close();await rm(dir2,{recursive:true});}
});

test('cross-project upgrade probe verifies the origin IP against the certificate',async()=>{
 const dir=await run();const s=await tlsServer(dir,403,'IP:127.0.0.2');
 try{await assert.rejects(requireDeniedUpgrade({origin:s.origin,ca_file:s.cert},'c','/attach','desktop'),e=>e.code==='ERR_TLS_CERT_ALTNAME_INVALID');assert.deepEqual(s.seen,[]);}
 finally{await s.close();await rm(dir,{recursive:true});}
});

test('terminal upgrade requires its own denial and rejects generic 403s',async()=>{
 for(const error of ['terminal_denied','desktop_denied','invalid_origin','unauthorized']){
  const dir=await run();const server=await tlsServer(dir,403,'IP:127.0.0.1',error);
  try{
   const q={origin:server.origin,ca_file:server.cert};
   const probe=requireDeniedUpgrade(q,'foreign-cookie','/attach','terminal');
   if(error==='terminal_denied')await probe;
   else await assert.rejects(probe,/missing terminal authorization denial/);
   assert.equal(server.seen[0].protocol,'shapebox-terminal-v1');
  }finally{await server.close();await rm(dir,{recursive:true});}
 }
});

async function foreignFixture(dir,server){
 const {q}=await request(dir);
 q.origin=server.origin;
 q.profiles.foreign.state_dir=dir;
 const session={version:1,origin:q.origin,user_id:hex('4'),cookie:'foreign-cookie',expires_at:new Date(Date.now()+60000)};
 await writeFile(join(dir,'session.json'),JSON.stringify(session),{mode:0o600});
 return q;
}

test('synthetic terminal boundary binds both denials to the same live operator terminal',async()=>{
 const dir=await run(),server=await tlsServer(dir,403,'IP:127.0.0.1','terminal_denied');
 try{
  const q=await foreignFixture(dir,server),adapter=new BrowserAdapter();
  const path='/v1/projects/'+q.project_id+'/machines/'+q.machine_id+'/terminals/'+hex('7');
  const socket={url:q.origin.replace('https:','wss:')+path+'/attach',protocol:'shapebox-terminal-v1',opened:true,closed:false,messages:1};
  adapter.pages.operator={evaluate:async()=>[socket]};
  adapter.pages.foreign={};
  let error='unauthorized';
  adapter.api=async(page,route,method,body)=>{
   assert.equal(page,adapter.pages.foreign);assert.equal(route,path+'/tickets');
   assert.equal(method,'POST');assert.deepEqual(body,{mode:'control'});
   return {status:403,data:{error}};
  };
  const checks={};await adapter.terminalBoundary(q,checks);
  assert.deepEqual(checks,{cross_project_terminal_ticket_denied:true,cross_project_terminal_attach_denied:true});
  assert.deepEqual(server.seen,[{url:path+'/attach',cookie:'__Host-shapebox=foreign-cookie',origin:q.origin,protocol:'shapebox-terminal-v1'}]);
  error='invalid_csrf';
  await assert.rejects(adapter.terminalBoundary(q,{}),/missing terminal ticket denial/);
  assert.equal(adapter.negative,false);assert.equal(server.seen.length,1);
 }finally{await server.close();await rm(dir,{recursive:true});}
});

test('synthetic foreign desktop open followed by close fails and still revokes the probe',async()=>{
 const dir=await run(),server=await tlsServer(dir,403);
 try{
  const q=await foreignFixture(dir,server),adapter=new BrowserAdapter();
  adapter.pages.operator={};
  adapter.pages.foreign={evaluate:async()=>({opened:true,closed:true})};
  let cleaned=false;
  adapter.api=async(page,path,method)=>{
   if(page===adapter.pages.foreign)return {status:403,data:{error:'unauthorized'}};
   if(method==='DELETE'){cleaned=true;return {status:200};}
   if(path.endsWith('/tickets'))return {status:201,data:{ticket:'synthetic'}};
   return {status:202,data:{desktop:{id:hex('7')}}};
  };
  const checks={};
  await assert.rejects(adapter.crossProject(q,checks),/foreign desktop socket opened/);
  assert.deepEqual(checks,{cross_project_attach_denied:true});
  assert(cleaned);assert.equal(adapter.negative,false);
 }finally{await server.close();await rm(dir,{recursive:true});}
});
