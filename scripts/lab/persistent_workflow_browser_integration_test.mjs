// Controlled loopback TLS/RFB fixture only: not installed guest acceptance.
import test from 'node:test';
import assert from 'node:assert/strict';
import https from 'node:https';
import {createHash} from 'node:crypto';
import {mkdtemp,realpath,chmod,writeFile,readFile,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join,resolve} from 'node:path';
import {spawnSync} from 'node:child_process';
import {loadBrowser} from './snapshot_recovery_browser.mjs';
import {BrowserAdapter,socketObserver} from './persistent_workflow_browser.mjs';

const id=c=>c.repeat(32), vendor=resolve('internal/httpapi/vendor');
const frame=payload=>{assert(payload.length<126);return Buffer.concat([Buffer.from([0x82,payload.length]),payload]);};
async function fixture(){
 const dir=await realpath(await mkdtemp(join(tmpdir(),'browser-rfb-proof-')));await chmod(dir,0o700);
 const key=join(dir,'key.pem'),cert=join(dir,'cert.pem');
 const result=spawnSync('openssl',['req','-x509','-newkey','rsa:2048','-nodes','-keyout',key,'-out',cert,'-days','1','-subj','/CN=localhost','-addext','subjectAltName=IP:127.0.0.1,DNS:localhost'],{stdio:'ignore'});assert.equal(result.status,0);await chmod(key,0o600);await chmod(cert,0o600);
 let retired=false;const sockets=new Set(),trace=[];
 const server=https.createServer({key:await readFile(key),cert:await readFile(cert)},async(req,res)=>{
  try{
   if(req.url.startsWith('/vendor/')){const file=resolve(vendor,req.url.slice('/vendor/'.length));assert(file.startsWith(vendor+'/'));res.setHeader('content-type','text/javascript');res.end(await readFile(file));return;}
   res.setHeader('content-type','application/json');
   if(req.url==='/v1/session'){const cookie=req.headers.cookie||'';const user=cookie.includes('viewer')?id('3'):cookie.includes('foreign')?id('4'):id('2');res.end(JSON.stringify({user:{id:user,platform_admin:false},csrf:'test-csrf'}));return;}
   if(req.url==='/v1/projects/'+id('a')+'/machines?id='+id('b')&&req.method==='GET'){res.end(JSON.stringify({machines:[{id:id('b'),generation:1,runtime_current:!retired,observed_state:retired?'stopped':'running'}]}));return;}
   if(req.url.endsWith('/desktops')&&req.method==='POST'){res.statusCode=202;res.end(JSON.stringify({desktop:{id:id('5')}}));return;}
   if(req.url.endsWith('/tickets')){res.statusCode=retired?409:201;res.end(JSON.stringify(retired?{error:'conflict'}:{ticket:'test-ticket'}));return;}
   res.setHeader('content-type','text/html');res.end('<!doctype html><title>controlled fixture</title><div id="workspace">controlled</div>');
  }catch{res.statusCode=500;res.end('{}');}
 });
 server.on('upgrade',(req,socket)=>{
  sockets.add(socket);socket.on('close',()=>sockets.delete(socket));socket.on('error',()=>{});
  const accept=createHash('sha1').update(req.headers['sec-websocket-key']+'258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
  socket.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: '+accept+'\r\nSec-WebSocket-Protocol: shapebox-desktop-v1\r\n\r\n');
  let bytes=Buffer.alloc(0),step=0;
  socket.on('data',part=>{
   bytes=Buffer.concat([bytes,part]);
   while(bytes.length>=2){let length=bytes[1]&127,offset=2;if(length===126){if(bytes.length<4)return;length=bytes.readUInt16BE(2);offset=4;}assert(length<65536);const masked=!!(bytes[1]&128);if(masked)offset+=4;if(bytes.length<offset+length)return;const op=bytes[0]&15,payload=Buffer.from(bytes.subarray(offset,offset+length));if(masked){const mask=bytes.subarray(offset-4,offset);for(let i=0;i<length;i++)payload[i]^=mask[i%4];}bytes=bytes.subarray(offset+length);
    trace.push({step,op,length,first:payload[0]});if(op===8){socket.end();return;}if(op===9){socket.write(Buffer.concat([Buffer.from([0x8a,payload.length]),payload]));continue;}
    if(step===0){assert(JSON.parse(payload).ticket==='test-ticket');socket.write(frame(Buffer.from('RFB 003.008\n')));step++;}
    else if(step===1){assert.equal(payload.toString(),'RFB 003.008\n');socket.write(frame(Buffer.from([1,1])));step++;}
    else if(step===2){assert.equal(payload[0],1);socket.write(frame(Buffer.alloc(4)));step++;}
    else if(step===3){const init=Buffer.alloc(28);init.writeUInt16BE(1,0);init.writeUInt16BE(1,2);init[4]=32;init[5]=24;init[7]=1;init.writeUInt16BE(255,8);init.writeUInt16BE(255,10);init.writeUInt16BE(255,12);init[14]=16;init[15]=8;init.writeUInt32BE(4,20);init.write('test',24);socket.write(frame(init));step++;}
    else if(payload[0]===3){const update=Buffer.alloc(20);update.writeUInt16BE(1,2);update.writeUInt16BE(1,8);update.writeUInt16BE(1,10);update[16]=50;socket.write(frame(update));}
   }
  });
 });
 await new Promise(done=>server.listen(0,'127.0.0.1',done));
 return {dir,cert,trace,origin:'https://127.0.0.1:'+server.address().port,retire(){retired=true;for(const s of sockets)s.end(Buffer.from([0x88,0]));},async close(){for(const s of sockets)s.destroy();await new Promise(done=>server.close(done));await rm(dir,{recursive:true});}};
}

test('real Chromium/noVNC probe observes unsolicited close across phases',async()=>{
 const f=await fixture();const {chromium}=await loadBrowser();const browser=await chromium.launch({headless:true});const adapter=new BrowserAdapter();adapter.browser=browser;
 try{
  // Deliberately test-only TLS bypass for a synthetic transport fixture. The
  // separate test below proves production adapter setup rejects this certificate.
  const context=await browser.newContext({ignoreHTTPSErrors:true});await context.addInitScript(socketObserver);adapter.contexts.operator=context;
  const q={origin:f.origin,project_id:id('a'),machine_id:id('b'),generation:1};
  try{await adapter.startProbe(q);}catch(e){console.log('controlled RFB trace',JSON.stringify(f.trace));throw e;}assert(adapter.probe);await adapter.probe.page.waitForFunction(()=>window.__workflowSockets[0].messages>3);
  adapter.previous={...q,phase:'initial'};assert.deepEqual(await adapter.beforeLifecycle('stop',id('c')),{receipt_id:id('c'),completed:true});await assert.rejects(adapter.beforeLifecycle('stop',id('d')));f.retire();const checks={};await adapter.previousClosed({...q,generation:2,phase:'cold_restart'},checks);
  assert.deepEqual(checks,{lifecycle_stream_closed:true,stale_generation_refused:true});assert.equal(adapter.probe,null);
 }finally{await adapter.close();await f.close();}
});

test('production adapter setup rejects untrusted browser TLS after CA preflight',async()=>{
 const f=await fixture();const adapter=new BrowserAdapter();
 try{
  const profiles={};for(const [role,char] of [['operator','2'],['viewer','3'],['foreign','4']]){
   const state=join(f.dir,role);const {mkdir}=await import('node:fs/promises');await mkdir(state,{mode:0o700});
   await writeFile(join(state,'session.json'),JSON.stringify({version:1,origin:f.origin,user_id:id(char),cookie:role,expires_at:new Date(Date.now()+600000).toISOString()}),{mode:0o600});profiles[role]={state_dir:state,user_id:id(char)};
  }
  await assert.rejects(adapter.setup({origin:f.origin,ca_file:f.cert,profiles}),error=>String(error).includes('ERR_CERT_AUTHORITY_INVALID'));
 }finally{await adapter.close();await f.close();}
});

// Row shape mirrors assets.go renderMachines (strong id, then dt/dd pairs); the
// signals test pins that shape in the dashboard source. A viewer page that
// survives a cold restart must never act on a row for the earlier generation.
test('real Chromium machine row is bound to the request generation',async()=>{
 const {chromium}=await loadBrowser();const browser=await chromium.launch({headless:true});const adapter=new BrowserAdapter();adapter.browser=browser;
 try{
  const page=await browser.newPage();page.setDefaultTimeout(3000);
  await page.setContent(`<select id="project-select"><option value="">Choose</option><option value="${id('a')}">p</option></select><ul id="machine-list"></ul><script>
   window.clicked=[];window.render=generations=>{const list=document.getElementById('machine-list');list.replaceChildren();for(const g of generations){const item=document.createElement('li');const s=document.createElement('strong');s.textContent='${id('b')}';item.append(s);const fields=document.createElement('dl');for(const [k,v] of [['Desired','running'],['Observed','running'],['Generation',g],['Host','n']]){const dt=document.createElement('dt');dt.textContent=k;const dd=document.createElement('dd');dd.textContent=String(v);fields.append(dt,dd);}item.append(fields);const b=document.createElement('button');b.textContent='View desktop';b.onclick=()=>window.clicked.push(g);item.append(b);list.append(item);}};
   document.getElementById('project-select').addEventListener('change',()=>{window.render([1]);setTimeout(()=>window.render([2]),400);});
  </script>`);
  const q={project_id:id('a'),machine_id:id('b'),generation:2};
  await adapter.select(page,q);assert.deepEqual(await page.evaluate(()=>[...document.querySelectorAll('#machine-list dd')].map(e=>e.textContent)),['running','running','2','n']);
  await adapter.row(page,q).getByRole('button',{name:'View desktop',exact:true}).click();assert.deepEqual(await page.evaluate(()=>window.clicked),[2]);
  // Only an earlier (or merely prefix-matching) generation rendered: never selected.
  for(const stale of [[1],[12],[20]]){await page.evaluate(g=>window.render(g),stale);await assert.rejects(adapter.row(page,q).getByRole('button',{name:'View desktop',exact:true}).click({timeout:800}),e=>e.name==='TimeoutError');}
  assert.deepEqual(await page.evaluate(()=>window.clicked),[2]);
  assert.throws(()=>adapter.row(page,{...q,generation:0}));
 }finally{await adapter.close();}
});
