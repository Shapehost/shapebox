// Tests for m3_fm_t2_browser.mjs. Static contract tests read the shipped
// gateway and dashboard sources. The end-to-end test drives the real dashboard
// in Chromium against a loopback fake control plane whose terminal lifetime is
// shortened (expires_at three seconds after creation); it runs only where a
// Playwright module and openssl exist, and contacts no lab host.
import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import https from 'node:https';
import {execFileSync} from 'node:child_process';
import {readFileSync,writeFileSync,mkdtempSync,mkdirSync,chmodSync,realpathSync,rmSync,existsSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join,resolve,extname} from 'node:path';
import {fileURLToPath} from 'node:url';
import {createHash,randomBytes} from 'node:crypto';
import {CLOSE_CONTRACT,classifyClose,expectClose,SESSION_ENDED_TEXT,DASHBOARD_SPEC,loadConfig,evaluate,runT2,preflight,loadSession,main,loadBrowser} from './m3_fm_t2_browser.mjs';

const read=p=>readFileSync(new URL(p,import.meta.url),'utf8');
const controller=read('../../internal/httpapi/terminal_controller.js');
const assets=read('../../internal/httpapi/assets.go');
const literal=name=>{const start=assets.indexOf('const '+name+' = `')+('const '+name+' = `').length;return assets.slice(start,assets.indexOf('`',start));};

test('the close contract is the gateway set of #473, in order',()=>{
 const src=read('../../internal/httpapi/stream_close.go');
 const vars=Object.fromEntries([...src.matchAll(/(close[A-Za-z]+)\s*=\s*streamClose\{(\d+|websocket\.StatusGoingAway), "([a-z_]+)"\}/g)].map(m=>[m[1],[m[2]==='websocket.StatusGoingAway'?1001:Number(m[2]),m[3]]]));
 const list=/var streamCloseReasons = \[\]streamClose\{([\s\S]*?)\n\}/.exec(src)[1].match(/close[A-Za-z]+/g).map(n=>vars[n]);
 assert.equal(list.length,16);assert.deepEqual(CLOSE_CONTRACT.map(x=>[...x]),list);
 const map=vm.runInNewContext('('+/STREAM_CLOSE_CODES = Object\.freeze\((\{[^}]*\})\)/.exec(controller)[1]+')');
 assert.deepEqual(Object.entries(map).sort(),CLOSE_CONTRACT.map(([c,r])=>[r,c]).sort());
});

test('each close code parses as typed only with its own reason',()=>{
 for(const [code,reason] of CLOSE_CONTRACT){
  const o=classifyClose(code,reason);assert.deepEqual(o,{code,reason,class:'typed'});assert(expectClose(o,reason));
  for(const [,other] of CLOSE_CONTRACT){if(other===reason)continue;assert(!expectClose(o,other));const m=classifyClose(code,other);assert.equal(m.class,'mismatch');assert(!expectClose(m,reason)&&!expectClose(m,other));}
  assert.equal(classifyClose(code,'').class,'mismatch');assert.equal(classifyClose(1000,reason).class,'mismatch');
 }
 assert.deepEqual(classifyClose(1006,''),{code:1006,reason:'',class:'no_frame'});
 assert.deepEqual(classifyClose(1000,''),{code:1000,reason:'',class:'untyped'});
 assert.deepEqual(classifyClose(1009,'x'),{code:1009,reason:'unrecognized',class:'untyped'});
 assert.deepEqual(classifyClose(4000,'cookie=secret'),{code:4000,reason:'unrecognized',class:'mismatch'});
 assert(!expectClose(null,'session_ended')&&!expectClose({code:4000,reason:'session_ended',class:'typed'},'no_such'));
});

test('the expected dashboard text, spec and selectors are the shipped ones',()=>{
 const states=vm.runInNewContext('('+/const CLOSE_STATES = Object\.freeze\((\{[\s\S]*?\})\);/.exec(controller)[1]+')');
 assert.deepEqual([...states.session_ended],['closed',SESSION_ENDED_TEXT]);
 assert(controller.includes('{rows:24, cols:80, idle_timeout_ms:60000, max_lifetime_ms:3600000}'));
 assert.deepEqual({...DASHBOARD_SPEC},{rows:24,cols:80,idle_timeout_ms:60000,max_lifetime_ms:3600000});
 const page=literal('page');for(const id of ['project-select','machine-list','terminal-new','terminal-reconnect','terminal-status'])assert(page.includes(`id="${id}"`),id);
 assert(assets.includes("const terminal=textNode('button','Terminal')")&&assets.includes("['Generation',m.generation]"));
 // Exercise the shipped state handler without depending on expression spelling.
 const window={}, elements=new Map();
 vm.runInNewContext(read('../../internal/httpapi/terminal_ui.js'),{window});
 const el=id=>{if(!elements.has(id))elements.set(id,{});return elements.get(id);};
 const ui=Object.assign(Object.create(window.AgentsTerminalUI.prototype),{el,term:{options:{}},hasSession:false});
 for(const [status,terminalID,newDisabled,reconnectDisabled] of [
  ['disconnected',null,false,true],
  ['connecting',null,true,true],
  ['disconnected','t',true,false],
  ['uncertain','t',true,false],
  ['error','t',true,false],
  ['connecting','t',true,true],
  ['draining','t',true,true],
  ['closed','t',false,true],
 ]){
  ui.state({status,terminalID});
  assert.equal(el('terminal-new').disabled,newDisabled,'New shell during '+status);
  assert.equal(el('terminal-reconnect').disabled,reconnectDisabled,'Reconnect during '+status);
 }
 // Run the shipped close handler against every typed gateway close.
 vm.runInNewContext(controller,{window});
 for(const [code,reason] of CLOSE_CONTRACT){
  const delays=[];
  const c=new window.AgentsTerminalController({render:{state(){}},timers:{setTimeout(_,delay){delays.push(delay);return 1;},clearTimeout(){}}});
  c.closed({code,reason});
  assert.deepEqual(delays,reason==='attachment_busy'?[3000]:[],reason);
 }
});

const env0=()=>({RUN:'lw2-20261201-t2a',PROJECT:'a'.repeat(32),MACHINE:'b'.repeat(32),GENERATION:'2',ORIGIN:'https://127.0.0.1:18443',CA_FILE:'/p/ca.pem',STATE_DIR:'/p/operator',RECEIPT_DIR:'/p/T2',LAB_CONFIRM:'--lab-confirm=T2:'+'b'.repeat(32)+':lw2-20261201-t2a'});
test('configuration refuses every malformed value',()=>{
 assert.equal(loadConfig(env0()).generation,2);
 const bad={RUN:['','lw7-20261201-a','lw2-20261201-A'],PROJECT:['','A'.repeat(32)],MACHINE:['b'.repeat(31)],GENERATION:['','0','02','x'],ORIGIN:['','http://127.0.0.1:1','https://localhost:1','https://127.0.0.1:1/','https://127.0.0.1:99999','https://10.0.0.1:1'],CA_FILE:['','ca','/p/../ca'],STATE_DIR:['/p/x/'],RECEIPT_DIR:['r'],PLAYWRIGHT_MODULE:['playwright'],LAB_CONFIRM:['','--lab-confirm=T1:'+'b'.repeat(32)+':lw2-20261201-t2a','--lab-confirm=T2:'+'c'.repeat(32)+':lw2-20261201-t2a','--lab-confirm=T2:'+'b'.repeat(32)+':lw2-20261201-t2b']};
 for(const [k,vs] of Object.entries(bad))for(const v of vs)assert.throws(()=>loadConfig({...env0(),[k]:v}),e=>e.refused&&e.message.startsWith(k+' must be'),k+'='+v);
});

const expires='2026-12-01T11:00:00.000Z',created='2026-12-01T10:00:00.000Z',T=Date.parse(expires);
const facts=(o={})=>({generation:2,terminal_id:'d'.repeat(32),offset_ms:0,after_close_ms:60000,tickets:[{at:T-3600000}],
 record:{id:'d'.repeat(32),machine_generation:2,open_spec:{...DASHBOARD_SPEC},created_at:created,expires_at:expires},
 sockets:[],final:{sockets:[{path:'/v1/projects/'+'a'.repeat(32)+'/machines/'+'b'.repeat(32)+'/terminals/'+'d'.repeat(32)+'/attach',protocol:'shapebox-terminal-v1',closed_at:T+400,code:4000,reason:'session_ended',client_close:false}],status:SESSION_ENDED_TEXT,new_shell_enabled:true,reconnect_disabled:true,now:T+400+60000},...o});
const withFinal=(f,o)=>{f.final={...f.final,...o};f.sockets=f.final.sockets;return f;};
const sock=(o)=>[{...facts().final.sockets[0],...o}];
test('evaluate passes only the documented T2 answer',()=>{
 const good=withFinal(facts(),{});const v=evaluate(good);assert(v.passed,JSON.stringify(v.checks));assert.equal(v.server_close_at,new Date(T+400).toISOString());
 const variants={
  'relay ended':withFinal(facts(),{sockets:sock({code:4003,reason:'relay_ended'})}),
  'reason mismatch':withFinal(facts(),{sockets:sock({reason:'idle_timeout'})}),
  'client closed':withFinal(facts(),{sockets:sock({client_close:true})}),
  'no frame':withFinal(facts(),{sockets:sock({code:1006,reason:''})}),
  'before lifetime':withFinal(facts(),{sockets:sock({closed_at:T-5000}),now:T+60000}),
  'long after lifetime':withFinal(facts(),{sockets:sock({closed_at:T+61000}),now:T+130000}),
  'still open':withFinal(facts(),{sockets:sock({closed_at:null,code:null,reason:null})}),
  'automatic reattach':withFinal(facts(),{sockets:[...sock({}),{...sock({})[0],closed_at:null,code:null}]}),
  'ticket after close':withFinal(facts({tickets:[{at:T-3600000},{at:T+3000}]}),{}),
  'second ticket before close':withFinal(facts({tickets:[{at:T-3600000},{at:T-1800000}]}),{}),
  'status text':withFinal(facts(),{status:'Terminal closed.'}),
  'reconnect offered':withFinal(facts(),{reconnect_disabled:false}),
  'new shell missing':withFinal(facts(),{new_shell_enabled:false}),
  'short watch':withFinal(facts(),{now:T+400+1000}),
  'other spec':withFinal(facts({record:{...facts().record,open_spec:{...DASHBOARD_SPEC,max_lifetime_ms:60000}}}),{}),
  'other generation':withFinal(facts({record:{...facts().record,machine_generation:3}}),{}),
  'other lifetime':withFinal(facts({record:{...facts().record,created_at:'2026-12-01T10:30:00.000Z'}}),{}),
  'other protocol':withFinal(facts(),{sockets:sock({protocol:'shapebox-desktop-v1'})}),
 };
 for(const [name,f] of Object.entries(variants))assert(!evaluate(f).passed,name);
 // The server clock offset moves the close relative to expires_at.
 assert(!evaluate(withFinal(facts({offset_ms:-10000}),{})).passed);
 assert(evaluate(withFinal(facts({offset_ms:-1500}),{})).passed);
});

// ---- end-to-end against the real dashboard ----
// SHAPEBOX_PLAYWRIGHT_MODULE names an installed Playwright module; the
// end-to-end tests are skipped without it.
function playwrightPath(){const p=process.env.SHAPEBOX_PLAYWRIGHT_MODULE;return p&&existsSync(p)?p:null;}
function openssl(dir,...args){execFileSync('openssl',args,{cwd:dir,stdio:'ignore'});}
function pki(dir,name){
 writeFileSync(join(dir,name+'-ca.ext'),'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n');
 writeFileSync(join(dir,name+'-leaf.ext'),'subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n');
 openssl(dir,'ecparam','-name','prime256v1','-genkey','-noout','-out',name+'-ca.key');
 openssl(dir,'req','-new','-key',name+'-ca.key','-subj','/CN='+name+'-ca','-out',name+'-ca.csr');
 openssl(dir,'x509','-req','-sha256','-in',name+'-ca.csr','-signkey',name+'-ca.key','-days','2','-extfile',name+'-ca.ext','-out',name+'-ca.pem');
 openssl(dir,'ecparam','-name','prime256v1','-genkey','-noout','-out',name+'-leaf.key');
 openssl(dir,'req','-new','-key',name+'-leaf.key','-subj','/CN=127.0.0.1','-out',name+'-leaf.csr');
 openssl(dir,'x509','-req','-sha256','-in',name+'-leaf.csr','-CA',name+'-ca.pem','-CAkey',name+'-ca.key','-CAcreateserial','-days','2','-extfile',name+'-leaf.ext','-out',name+'-leaf.pem');
}

function wsAccept(req,socket,protocol){
 const accept=createHash('sha1').update(req.headers['sec-websocket-key']+'258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
 socket.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: '+accept+'\r\nSec-WebSocket-Protocol: '+protocol+'\r\n\r\n');
 let buf=Buffer.alloc(0);const ws={onmessage:null,closed:false,
  send(s){if(ws.closed)return;const p=Buffer.from(s);const h=p.length<126?Buffer.from([0x81,p.length]):Buffer.from([0x81,126,p.length>>8,p.length&255]);socket.write(Buffer.concat([h,p]));},
  close(code,reason=''){if(ws.closed)return;ws.closed=true;const r=Buffer.from(reason);const b=Buffer.alloc(2);b.writeUInt16BE(code);socket.write(Buffer.concat([Buffer.from([0x88,2+r.length]),b,r]));setTimeout(()=>socket.destroy(),200);}};
 socket.on('error',()=>{});
 socket.on('data',part=>{buf=Buffer.concat([buf,part]);while(buf.length>=2){let n=buf[1]&127,o=2;if(n===126){if(buf.length<4)return;n=buf.readUInt16BE(2);o=4;}o+=4;if(buf.length<o+n)return;const op=buf[0]&15,mask=buf.subarray(o-4,o),p=Buffer.from(buf.subarray(o,o+n));for(let i=0;i<n;i++)p[i]^=mask[i%4];buf=buf.subarray(o+n);if(op===8){ws.closed=true;socket.end();return;}if(op===1)ws.onmessage?.(p.toString());}});
 return ws;
}

// A loopback control plane serving the shipped dashboard: one operator, one
// project and machine, terminals whose lifetime ends `lifetimeMs` after
// creation, closing with `closeWith` at expiry.
function fakeControlPlane(dir,{lifetimeMs=3000,closeWith=[4000,'session_ended']}={}){
 const P='a'.repeat(32),M='b'.repeat(32),httpapi=fileURLToPath(new URL('../../internal/httpapi',import.meta.url));
 const dashboard={'/':literal('page'),'/app.js':literal('script'),'/app.css':literal('styles')};
 const types={'.js':'text/javascript; charset=utf-8','.css':'text/css'};
 const terminals=new Map(),seen={tickets:0,attaches:0,idle:0};
 const json=(res,s,v)=>{res.statusCode=s;res.setHeader('content-type','application/json');res.end(JSON.stringify(v));};
 const authed=req=>/(^|; )__Host-shapebox=operator-cookie(;|$)/.test(req.headers.cookie||'');
 const server=https.createServer({key:readFileSync(join(dir,'good-leaf.key')),cert:readFileSync(join(dir,'good-leaf.pem'))},async(req,res)=>{
  const path=new URL(req.url,'https://x').pathname;
  if(req.method==='GET'&&!path.startsWith('/v1/')){
   if(dashboard[path]!==undefined){res.setHeader('content-type',path==='/'?'text/html; charset=utf-8':types[extname(path)]);return res.end(dashboard[path]);}
   const named=/^\/([a-z-]+)\.js$/.exec(path);const file=named?resolve(httpapi,named[1].replaceAll('-','_')+'.js'):path.startsWith('/vendor/')?resolve(httpapi,'.'+path):null;
   if(!file||!existsSync(file)){res.statusCode=404;return res.end();}
   res.setHeader('content-type',types[extname(file)]||'text/css');return res.end(readFileSync(file));
  }
  if(path==='/v1/oidc/config')return json(res,200,{enabled:false});
  if(!authed(req))return json(res,401,{error:'unauthorized'});
  if(req.method!=='GET'&&(req.headers.origin!==origin()||req.headers['x-csrf-token']!=='csrf-operator'))return json(res,403,{error:'csrf'});
  const body=await new Promise(done=>{const c=[];req.on('data',b=>c.push(b));req.on('end',()=>{try{done(JSON.parse(Buffer.concat(c).toString()||'{}'));}catch{done({});}});});
  if(path==='/v1/session')return json(res,200,{user:{id:'c'.repeat(32),email:'operator@example.test',platform_admin:false},csrf:'csrf-operator',terminal_relay_enabled:true,desktop_relay_enabled:false,file_stream_enabled:false,preview_enabled:false});
  if(path==='/v1/projects')return json(res,200,{projects:[{id:P,name:'Fixture',role:'operator'}]});
  const base='/v1/projects/'+P;
  if(path===base+'/machine-templates')return json(res,200,{can_manage:true,templates:[]});
  if(path===base+'/machines')return json(res,200,{machines:[{id:M,project_id:P,desired_state:'running',observed_state:'running',runtime_current:true,generation:2,observed_at:new Date().toISOString(),template_id:'t',node_id:'n'}]});
  if(path===base+'/snapshot-recovery')return json(res,200,{snapshots:[],publications:[],restores:[],observed_at:new Date().toISOString()});
  const mb=base+'/machines/'+M;
  if(path===mb+'/idle-policy'){seen.idle++;return json(res,200,{policy:{version:1,idle_seconds:0,max_runtime_seconds:0},leases:[]});}
  if(path===mb+'/terminals'&&req.method==='POST'){
   const id=randomBytes(16).toString('hex'),exp=Date.now()+lifetimeMs;
   const t={id,epoch:randomBytes(16).toString('hex'),expires:exp,spec:body.open_spec,sequence:1};terminals.set(id,t);
   return json(res,202,{replayed:false,terminal:{id,project_id:P,machine_id:M,machine_generation:2,open_spec:t.spec,phase:'pending',created_at:new Date(exp-3600000).toISOString(),expires_at:new Date(exp).toISOString()}});
  }
  let m=new RegExp('^'+mb+'/terminals/([0-9a-f]{32})(/tickets)?$').exec(path);
  if(m){const t=terminals.get(m[1]);if(!t)return json(res,404,{});
   if(m[2]){seen.tickets++;return json(res,201,{ticket:randomBytes(32).toString('base64url'),expires_at:new Date(Date.now()+60000).toISOString()});}
   return json(res,200,{id:t.id,project_id:P,machine_id:M,machine_generation:2,open_spec:t.spec,phase:'open',created_at:new Date(t.expires-3600000).toISOString(),expires_at:new Date(t.expires).toISOString()});}
  return json(res,404,{error:'not_found'});
 });
 server.on('upgrade',(req,socket)=>{
  const m=new RegExp('^/v1/projects/'+P+'/machines/'+M+'/terminals/([0-9a-f]{32})/attach$').exec(new URL(req.url,'https://x').pathname);
  const t=m&&terminals.get(m[1]);
  if(!t||!authed(req)||req.headers.origin!==origin()||req.headers['sec-websocket-protocol']!=='shapebox-terminal-v1'){socket.end('HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n');return;}
  seen.attaches++;const ws=wsAccept(req,socket,'shapebox-terminal-v1');let first=true;
  const answer=(q,extra={})=>ws.send(JSON.stringify({version:1,session_id:t.id,agent_epoch:t.epoch,request_sha256:createHash('sha256').update(q).digest('hex'),status:'running',next_sequence:t.sequence,first_offset:0,next_offset:0,...extra}));
  const timer=setTimeout(()=>ws.close(...closeWith),Math.max(0,t.expires-Date.now()));
  socket.on('close',()=>clearTimeout(timer));
  ws.onmessage=q=>{const f=JSON.parse(q);if(first){first=false;assert.equal(typeof f.ticket,'string');return answer(q);}
   if(f.op==='resize'||f.op==='input'){t.sequence=f.sequence+1;return answer(q);}
   if(f.op==='read')return setTimeout(()=>answer(q,{next_offset:f.cursor}),20);};
 });
 let port=0;const origin=()=>'https://127.0.0.1:'+port;
 servers.add(server);return new Promise(done=>server.listen(0,'127.0.0.1',()=>{port=server.address().port;done({server,origin:origin(),seen,terminals});}));
}

const servers=new Set();
function stop(){for(const s of servers){s.closeAllConnections?.();s.close();}servers.clear();}
function privateTree(){
 const dir=realpathSync(mkdtempSync(join(tmpdir(),'t2-')));chmodSync(dir,0o700);
 pki(dir,'good');pki(dir,'other');
 for(const f of ['good-ca.pem','other-ca.pem'])chmodSync(join(dir,f),0o600);
 mkdirSync(join(dir,'operator'),{mode:0o700});mkdirSync(join(dir,'receipts'),{mode:0o700});
 return dir;
}
function writeSession(dir,origin,expires=Date.now()+3*3600000){writeFileSync(join(dir,'operator','session.json'),JSON.stringify({version:1,origin,user_id:'c'.repeat(32),cookie:'operator-cookie',csrf:'csrf-operator',expires_at:new Date(expires).toISOString()}),{mode:0o600});}
const fast={pollMs:200,afterCloseMs:1500,graceMs:10000,connectMs:30000};
const envFor=(dir,origin,over={})=>({...env0(),ORIGIN:origin,CA_FILE:join(dir,'good-ca.pem'),STATE_DIR:join(dir,'operator'),RECEIPT_DIR:join(dir,'receipts'),...over});

const pw=playwrightPath();
let haveOpenSSL=true;try{execFileSync('openssl',['version'],{stdio:'ignore'});}catch{haveOpenSSL=false;}
const e2e=pw&&haveOpenSSL?test:test.skip;

e2e('a held dashboard session past its lifetime closes 4000 with no retry',{timeout:180000},async()=>{
 const dir=privateTree();
 try{
  const cp=await fakeControlPlane(dir);writeSession(dir,cp.origin);
  const {chromium}=await loadBrowser(pw);
  const code=await main(envFor(dir,cp.origin),{chromium,timing:fast});
  cp.server.close();
  const r=JSON.parse(readFileSync(join(dir,'receipts','t2-lw2-20261201-t2a.json'),'utf8'));
  assert.equal(code,0,JSON.stringify(r));assert.equal(r.passed,true);
  assert.deepEqual(r.close,{code:4000,reason:'session_ended',class:'typed'});
  assert.equal(r.status_text,SESSION_ENDED_TEXT);assert.equal(r.ticket_requests,1);assert.equal(cp.seen.attaches,1);assert.equal(cp.seen.tickets,1);
  assert.deepEqual(r.idle_policy,{version:1,idle_seconds:0,max_runtime_seconds:0});
  const text=JSON.stringify(r);for(const s of ['operator-cookie','csrf-operator'])assert(!text.includes(s),s);
  assert.equal(await main(envFor(dir,cp.origin),{chromium,timing:fast}),2,'a second run with the same RUN is refused');
 }finally{stop();rmSync(dir,{recursive:true,force:true});}
});

e2e('another close, an unpinned key or another CA fails',{timeout:180000},async()=>{
 const dir=privateTree();
 try{
  const cp=await fakeControlPlane(dir,{closeWith:[4003,'relay_ended']});writeSession(dir,cp.origin);
  const {chromium}=await loadBrowser(pw);
  assert.equal(await main(envFor(dir,cp.origin),{chromium,timing:fast}),1);
  const r=JSON.parse(readFileSync(join(dir,'receipts','t2-lw2-20261201-t2a.json'),'utf8'));
  assert.equal(r.passed,false);assert.equal(r.checks.closed_session_ended,false);assert.deepEqual(r.close,{code:4003,reason:'relay_ended',class:'typed'});
  // Chromium accepts only the pinned key: another pin cannot load the dashboard.
  const cfg=loadConfig(envFor(dir,cp.origin,{RUN:'lw2-20261201-t2b',LAB_CONFIRM:'--lab-confirm=T2:'+'b'.repeat(32)+':lw2-20261201-t2b'}));
  const session=await loadSession(cfg);
  await assert.rejects(runT2(cfg,session,{spki:createHash('sha256').update('other').digest('base64')},{chromium,timing:fast}),/ERR_CERT|net::/);
  // Node trusts only CA_FILE.
  await assert.rejects(preflight({...cfg,ca:join(dir,'other-ca.pem')},session));
  // A session that expires inside the hold is refused before any request.
  writeSession(dir,cp.origin,Date.now()+3600000);
  assert.equal(await main(envFor(dir,cp.origin,{RUN:'lw2-20261201-t2c',LAB_CONFIRM:'--lab-confirm=T2:'+'b'.repeat(32)+':lw2-20261201-t2c'}),{chromium,timing:fast}),2);
  cp.server.close();
 }finally{stop();rmSync(dir,{recursive:true,force:true});}
});

test('an idle policy that could suspend the machine is refused before the browser starts',{timeout:60000},async()=>{
 if(!haveOpenSSL)return;
 // An idle timeout or a maximum runtime: either can suspend the machine.
 for(const policy of [{version:1,idle_seconds:900,max_runtime_seconds:0},{version:1,idle_seconds:0,max_runtime_seconds:7200}]){
  const dir=privateTree();
  try{
   const cp=await fakeControlPlane(dir);writeSession(dir,cp.origin);
   cp.server.removeAllListeners('request');
   cp.server.on('request',(req,res)=>{res.setHeader('content-type','application/json');res.end(JSON.stringify(req.url.endsWith('/idle-policy')?{policy}:{user:{id:'c'.repeat(32),platform_admin:false}}));});
   let launched=false;const chromium={launch:async()=>{launched=true;throw Error('must not launch');}};
   assert.equal(await main(envFor(dir,cp.origin),{chromium,timing:fast}),1);
   const r=JSON.parse(readFileSync(join(dir,'receipts','t2-lw2-20261201-t2a.json'),'utf8'));
   assert(!launched);assert.match(r.error,/idle policy/);
   cp.server.close();
  }finally{stop();rmSync(dir,{recursive:true,force:true});}
 }
});
