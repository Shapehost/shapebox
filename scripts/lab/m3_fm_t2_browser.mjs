#!/usr/bin/env node
// M3 installed fault matrix T2 (BRW-26): a scripted browser session held past
// the terminal's absolute lifetime (docs/runbooks/m3-installed-fault-matrix.md).
//
// Lab-only. It drives the shipped dashboard in headless Chromium as the
// operator: opens the fixture machine's Terminal panel, chooses New shell (the
// dashboard's own open spec: 60 s idle, 3600 s absolute lifetime), keeps the
// page attached (the dashboard polls reads, so the shell never goes idle) until
// the gateway ends the stream, then watches the page for AFTER_CLOSE_MS more.
// It passes only when the terminal socket closed with 4000 `session_ended` at
// or after the terminal's expires_at, the dashboard shows the session_ended
// message with New shell offered and Reconnect disabled, and no new terminal
// socket and no ticket request followed (no automatic retry).
//
// Configuration is the environment only:
//   RUN=lw2-<YYYYMMDD>-<1..12 [a-z0-9]>   PROJECT, MACHINE=<32 hex>   GENERATION=<n>
//   ORIGIN=https://127.0.0.1:<port>       CA_FILE (0600)   STATE_DIR (0700, session.json 0600)
//   RECEIPT_DIR (an existing 0700 directory)
//   LAB_CONFIRM=--lab-confirm=T2:<MACHINE>:<RUN>
//   PLAYWRIGHT_MODULE (optional, absolute path of an installed Playwright module)
// It refuses (exit 2) before any request unless every value matches, the CLI
// session outlives the hold, and no receipt exists for RUN. Before the browser
// starts it refuses unless the session is the operator's (not an
// administrator) and the machine's idle policy cannot suspend it during the
// hold.
//
// Trust: Node verifies the origin's certificate against CA_FILE only; Chromium
// is then told to accept exactly that verified leaf key
// (--ignore-certificate-errors-spki-list) and nothing else. No
// ignoreHTTPSErrors, no global certificate bypass.
//
// The receipt (<RECEIPT_DIR>/t2-<RUN>.json, 0600, exclusive) records socket
// paths, close codes, timings and status text. It never records the cookie,
// a ticket or terminal bytes. Exit 0 passed; 1 a check failed; 2 refused.
import assert from 'node:assert/strict';
import {readFile,lstat,realpath,open} from 'node:fs/promises';
import {constants} from 'node:fs';
import {dirname,isAbsolute,join,normalize} from 'node:path';
import {pathToFileURL,fileURLToPath} from 'node:url';
import {createRequire} from 'node:module';
import {createHash,X509Certificate} from 'node:crypto';
import https from 'node:https';

// #473's typed close contract (internal/httpapi/stream_close.go, in its order).
export const CLOSE_CONTRACT=Object.freeze([[4000,'session_ended'],[4001,'idle_timeout'],[4002,'invalid_message'],[4003,'relay_ended'],[4401,'unauthorized'],[4403,'revoked'],[4409,'attachment_busy'],[4410,'ticket_expired'],[4411,'ticket_used'],[4412,'generation_mismatch'],[4422,'session_unavailable'],[4429,'capacity'],[4500,'server_error'],[4503,'node_unavailable'],[4504,'node_timeout'],[1001,'server_shutdown']]);
const byReason=new Map(CLOSE_CONTRACT.map(([c,r])=>[r,c])),codes=new Set(CLOSE_CONTRACT.map(([c])=>c));
// classifyClose: "typed" only for a documented pair; "mismatch" for a
// documented code or reason out of its pair (the dashboard ignores it);
// "no_frame" for 1006; "untyped" otherwise. An unknown reason is never echoed.
export function classifyClose(code,reason){
 if(code===1006)return {code:1006,reason:'',class:'no_frame'};
 const known=typeof reason==='string'&&byReason.has(reason);
 const r=known?reason:typeof reason==='string'&&reason.length>0?'unrecognized':'';
 if(known&&byReason.get(reason)===code)return {code,reason:r,class:'typed'};
 return {code,reason:r,class:known||codes.has(code)?'mismatch':'untyped'};
}
export const expectClose=(o,reason)=>o?.class==='typed'&&byReason.get(reason)===o.code&&o.reason===reason;
// internal/httpapi/terminal_controller.js CLOSE_STATES.session_ended and the
// dashboard's New shell spec.
export const SESSION_ENDED_TEXT='The terminal session has ended or expired. Start a new shell explicitly if needed.';
export const DASHBOARD_SPEC=Object.freeze({rows:24,cols:80,idle_timeout_ms:60000,max_lifetime_ms:3600000});
export const TIMING=Object.freeze({pollMs:30000,afterCloseMs:60000,graceMs:180000,connectMs:120000});

const hex32=/^[0-9a-f]{32}$/;
export function loadConfig(env){
 const c={run:env.RUN??'',project:env.PROJECT??'',machine:env.MACHINE??'',generation:env.GENERATION??'',origin:env.ORIGIN??'',ca:env.CA_FILE??'',state:env.STATE_DIR??'',receipts:env.RECEIPT_DIR??'',confirm:env.LAB_CONFIRM??'',playwright:env.PLAYWRIGHT_MODULE??''};
 const need=(ok,name,form)=>{if(!ok)throw Object.assign(Error(name+' must be '+form),{refused:true});};
 need(/^lw2-20[0-9]{6}-[a-z0-9]{1,12}$/.test(c.run),'RUN','lw2-<YYYYMMDD>-<1..12 [a-z0-9]>');
 need(hex32.test(c.project),'PROJECT','32 lowercase hex');
 need(hex32.test(c.machine),'MACHINE','32 lowercase hex');
 need(/^[1-9][0-9]{0,14}$/.test(c.generation),'GENERATION','the machine generation, a positive decimal');
 const m=/^https:\/\/(127\.0\.0\.1|\[::1\]):([1-9][0-9]{0,4})$/.exec(c.origin);
 need(m&&Number(m[2])<=65535,'ORIGIN','https://127.0.0.1:<port> or https://[::1]:<port>');
 for(const [name,p] of [['CA_FILE',c.ca],['STATE_DIR',c.state],['RECEIPT_DIR',c.receipts]])need(isAbsolute(p)&&normalize(p)===p&&!p.endsWith('/')&&!/[\n\r]/.test(p),name,'an absolute clean path');
 need(c.playwright===''||isAbsolute(c.playwright)&&normalize(c.playwright)===c.playwright,'PLAYWRIGHT_MODULE','empty or an absolute clean path');
 need(c.confirm==='--lab-confirm=T2:'+c.machine+':'+c.run,'LAB_CONFIRM','exactly --lab-confirm=T2:<MACHINE>:<RUN>');
 return {...c,generation:Number(c.generation)};
}

// Owner-only file (0600, one link) or directory (0700) of this user, reached
// through its canonical path.
export async function privatePath(path,directory=false){
 assert(isAbsolute(path)&&await realpath(path)===path,'private canonical path required');
 const s=await lstat(path);
 assert(s.uid===process.getuid()&&(s.mode&0o777)===(directory?0o700:0o600)&&(directory?s.isDirectory():s.isFile()&&s.nlink===1&&s.size<=65536),'private owner-only path required');
}

export async function loadSession(cfg,now=Date.now(),holdMs=DASHBOARD_SPEC.max_lifetime_ms+TIMING.graceMs+TIMING.afterCloseMs+600000){
 await privatePath(cfg.state,true);const path=join(cfg.state,'session.json');await privatePath(path);
 const s=JSON.parse(await readFile(path,'utf8'));
 assert(s&&s.version===1&&s.origin===cfg.origin&&hex32.test(s.user_id)&&typeof s.cookie==='string'&&s.cookie.length>0&&s.cookie.length<4096&&!/[;\s]/.test(s.cookie),'invalid CLI session');
 // The attachment is bounded by the auth session's own expiry: a session
 // expiring inside the hold would end the stream 4401 before the lifetime.
 assert(Date.parse(s.expires_at)>now+holdMs,'CLI session expires before the hold ends');
 return s;
}

// One CA-verified HTTPS GET from Node. Returns the answer, the server's Date
// and the SHA-256 (base64) of the verified leaf's SubjectPublicKeyInfo.
export async function verifiedGet(cfg,ca,cookie,path){
 return new Promise((done,fail)=>{
  const req=https.request(cfg.origin+path,{ca,rejectUnauthorized:true,agent:false,timeout:15000,headers:{Cookie:'__Host-agents-cloud='+cookie,Origin:cfg.origin}},res=>{
   const chunks=[];let size=0,spki=null;
   try{const raw=res.socket.getPeerCertificate(false)?.raw;assert(raw&&res.socket.authorized===true,'peer certificate not verified');spki=createHash('sha256').update(new X509Certificate(raw).publicKey.export({type:'spki',format:'der'})).digest('base64');}catch(e){req.destroy(e);return;}
   res.on('data',b=>{size+=b.length;if(size>65536){req.destroy(Error('response exceeds bound'));return;}chunks.push(b);});
   res.on('end',()=>{try{done({status:res.statusCode,date:Date.parse(res.headers.date),body:JSON.parse(Buffer.concat(chunks).toString('utf8')||'null'),spki});}catch(e){fail(e);}});
  });
  req.on('timeout',()=>req.destroy(Error('TLS request timeout')));req.on('error',fail);req.end();
 });
}

export async function preflight(cfg,session){
 await privatePath(cfg.ca);const ca=await readFile(cfg.ca);
 const who=await verifiedGet(cfg,ca,session.cookie,'/v1/session');
 assert(who.status===200&&who.body?.user?.id===session.user_id&&who.body.user.platform_admin===false,'session is not the operator');
 const idle=await verifiedGet(cfg,ca,session.cookie,'/v1/projects/'+cfg.project+'/machines/'+cfg.machine+'/idle-policy');
 assert(idle.status===200&&idle.spki===who.spki,'idle policy unavailable');
 const p=idle.body?.policy;
 // Terminal reads are passive: only an idle policy of 0 (and no maximum
 // runtime) keeps the machine from suspending during the hour.
 assert(p&&p.idle_seconds===0&&p.max_runtime_seconds===0,'idle policy could suspend the machine during the hold');
 return {spki:who.spki,idle_policy:p};
}

// Installed in the page before any dashboard script. Records each WebSocket's
// path (no query), subprotocol, timings and close, and never message data.
export function socketObserver(){
 const Native=window.WebSocket;const sockets=[];window.__t2Sockets=sockets;
 window.WebSocket=new Proxy(Native,{construct(target,args){
  const socket=new target(...args);let path='';try{path=new URL(String(args[0])).pathname;}catch{}
  const r={path,protocol:String(args[1]??''),constructed_at:Date.now(),opened_at:null,closed_at:null,code:null,reason:null,client_close:false};sockets.push(r);
  socket.addEventListener('open',()=>{r.opened_at=Date.now();});
  socket.addEventListener('close',e=>{r.closed_at=Date.now();r.code=e.code;r.reason=/^[a-z_]{1,32}$/.test(e.reason)?e.reason:e.reason?'unrecognized':'';});
  const close=socket.close.bind(socket);socket.close=(...v)=>{if(r.closed_at===null)r.client_close=true;return close(...v);};
  return socket;
 }});
}
export function pageState(){
 const e=id=>document.getElementById(id);
 return {sockets:window.__t2Sockets.map(s=>({...s})),status:e('terminal-status')?.textContent??null,new_shell_enabled:e('terminal-new')?!e('terminal-new').disabled:null,reconnect_disabled:e('terminal-reconnect')?e('terminal-reconnect').disabled:null,now:Date.now()};
}

const attachPath=/^\/v1\/projects\/([0-9a-f]{32})\/machines\/([0-9a-f]{32})\/terminals\/([0-9a-f]{32})\/attach$/;
const ticketPath=/^\/v1\/projects\/([0-9a-f]{32})\/machines\/([0-9a-f]{32})\/terminals\/([0-9a-f]{32})\/tickets$/;

// evaluate decides the case from the recorded facts alone.
export function evaluate(f){
 const checks={};
 const terminals=f.sockets.filter(s=>attachPath.test(s.path));
 const closed=terminals[0];
 checks.one_terminal_socket=terminals.length===1&&closed?.protocol==='agents-cloud-terminal-v1';
 checks.dashboard_spec=JSON.stringify(f.record?.open_spec)===JSON.stringify(DASHBOARD_SPEC);
 checks.record_bound=f.record?.machine_generation===f.generation&&f.record?.id===f.terminal_id&&Date.parse(f.record?.expires_at)-Date.parse(f.record?.created_at)===DASHBOARD_SPEC.max_lifetime_ms;
 const close=closed&&closed.closed_at!==null?classifyClose(closed.code,closed.reason):null;
 checks.closed_session_ended=expectClose(close,'session_ended')&&closed.client_close===false;
 // The page's clock is mapped to the server's through the Date header (1 s
 // resolution): the close may not precede expires_at by more than that.
 const serverClose=closed?.closed_at!=null?closed.closed_at+f.offset_ms:null;
 const expires=Date.parse(f.record?.expires_at);
 checks.after_lifetime=serverClose!==null&&serverClose>=expires-2000&&serverClose<=expires+60000;
 checks.no_retry=f.tickets.length===1&&f.tickets.every(t=>closed?.closed_at==null||t.at<closed.closed_at)&&f.final.sockets.filter(s=>attachPath.test(s.path)).length===1;
 checks.watched_after_close=closed?.closed_at!=null&&f.final.now-closed.closed_at>=f.after_close_ms;
 checks.dashboard_message=f.final.status===SESSION_ENDED_TEXT;
 checks.new_shell_offered=f.final.new_shell_enabled===true&&f.final.reconnect_disabled===true;
 return {checks,close,server_close_at:serverClose===null?null:new Date(serverClose).toISOString(),passed:Object.values(checks).every(v=>v===true)};
}

export async function loadBrowser(explicit){
 if(explicit)return import(pathToFileURL(explicit).href);
 return import(createRequire(import.meta.url).resolve('playwright'));
}

// runT2 drives one held session. deps.chromium is Playwright's chromium; timing
// may be shortened only by tests.
export async function runT2(cfg,session,trust,{chromium,timing=TIMING,sleep=ms=>new Promise(r=>setTimeout(r,ms))}){
 const facts={generation:cfg.generation,tickets:[],sockets:[],after_close_ms:timing.afterCloseMs};
 const browser=await chromium.launch({headless:true,args:['--ignore-certificate-errors-spki-list='+trust.spki]});
 let crashed=false;
 try{
  const context=await browser.newContext({viewport:{width:1280,height:900},ignoreHTTPSErrors:false});
  await context.addCookies([{name:'__Host-agents-cloud',value:session.cookie,url:cfg.origin,secure:true,httpOnly:true,sameSite:'Strict'}]);
  await context.addInitScript(socketObserver);
  const page=await context.newPage();page.setDefaultTimeout(30000);
  page.on('crash',()=>{crashed=true;});
  page.on('request',r=>{try{const u=new URL(r.url());if(r.method()==='POST'&&ticketPath.test(u.pathname))facts.tickets.push({at:Date.now()});}catch{}});
  await page.goto(cfg.origin+'/');
  await page.locator('#project-select').selectOption(cfg.project);
  const row=page.locator('#machine-list > li').filter({has:page.locator('strong',{hasText:cfg.machine})}).filter({has:page.locator('dt:text-is("Generation") + dd',{hasText:new RegExp('^'+cfg.generation+'$')})});
  await row.getByRole('button',{name:'Terminal',exact:true}).click();
  await page.locator('#terminal-new').click();
  await page.waitForFunction(()=>document.querySelector('#terminal-status').textContent.startsWith('Connected.'),null,{timeout:timing.connectMs});
  facts.connected_at=new Date().toISOString();
  let state=await page.evaluate(pageState);
  const live=state.sockets.filter(s=>attachPath.test(s.path));
  assert(live.length===1,'expected one terminal socket');
  const [,p,m,id]=attachPath.exec(live[0].path);assert(p===cfg.project&&m===cfg.machine,'terminal socket for another machine');
  facts.terminal_id=id;
  const rec=await page.evaluate(async path=>{const r=await fetch(path,{credentials:'same-origin',cache:'no-store'});return {status:r.status,date:r.headers.get('date'),body:await r.json()};},'/v1/projects/'+cfg.project+'/machines/'+cfg.machine+'/terminals/'+id);
  assert(rec.status===200,'terminal record unavailable');
  facts.record={id:rec.body.id,machine_generation:rec.body.machine_generation,open_spec:rec.body.open_spec,created_at:rec.body.created_at,expires_at:rec.body.expires_at};
  facts.offset_ms=Date.parse(rec.date)-state.now;
  const expires=Date.parse(rec.body.expires_at);assert(Number.isFinite(expires)&&Number.isFinite(facts.offset_ms),'terminal expiry unknown');
  const deadline=expires-facts.offset_ms+timing.graceMs;
  for(;;){
   assert(!crashed,'browser page crashed');
   state=await page.evaluate(pageState);
   const t=state.sockets.find(s=>attachPath.test(s.path));
   if(t?.closed_at!=null)break;
   assert(Date.now()<deadline,'terminal socket still open after expires_at plus grace');
   await sleep(Math.min(timing.pollMs,Math.max(100,deadline-Date.now())));
  }
  const closedAt=state.sockets.find(s=>attachPath.test(s.path)).closed_at;
  while(Date.now()-closedAt<timing.afterCloseMs){assert(!crashed,'browser page crashed');await sleep(Math.min(timing.pollMs,timing.afterCloseMs));}
  facts.final=await page.evaluate(pageState);
  facts.sockets=facts.final.sockets;
  return facts;
 }finally{await browser.close();}
}

async function writeReceipt(cfg,value){
 await privatePath(cfg.receipts,true);
 const f=await open(join(cfg.receipts,'t2-'+cfg.run+'.json'),constants.O_WRONLY|constants.O_CREAT|constants.O_EXCL|constants.O_NOFOLLOW,0o600);
 try{await f.writeFile(JSON.stringify(value,null,2)+'\n');await f.sync();}finally{await f.close();}
}

export async function main(env=process.env,deps={}){
 let cfg,session,trust;
 try{
  cfg=loadConfig(env);
  await privatePath(cfg.receipts,true);
  try{await lstat(join(cfg.receipts,'t2-'+cfg.run+'.json'));throw Object.assign(Error('a receipt for this RUN exists'),{refused:true});}catch(e){if(e.code!=='ENOENT')throw e;}
  session=await loadSession(cfg);
 }catch(e){console.log('refused: '+(e.refused?e.message:'private configuration invalid'));return 2;}
 const receipt={case:'T2',run:cfg.run,project_id:cfg.project,machine_id:cfg.machine,generation:cfg.generation,expected:{code:4000,reason:'session_ended',dashboard_retry:'none'},started_at:new Date().toISOString(),passed:false};
 try{
  trust=await preflight(cfg,session);receipt.idle_policy=trust.idle_policy;
  const chromium=deps.chromium??(await loadBrowser(cfg.playwright)).chromium;
  const facts=await runT2(cfg,session,trust,{chromium,...(deps.timing?{timing:deps.timing}:{})});
  const verdict=evaluate(facts);
  Object.assign(receipt,{terminal_id:facts.terminal_id,record:facts.record,connected_at:facts.connected_at,offset_ms:facts.offset_ms,sockets:facts.sockets,ticket_requests:facts.tickets.length,status_text:facts.final.status,new_shell_enabled:facts.final.new_shell_enabled,reconnect_disabled:facts.final.reconnect_disabled},verdict);
 }catch(e){receipt.error=String(e?.message??e).replace(/[A-Za-z0-9+/_-]{24,}={0,2}/g,m=>/^[0-9a-f]+$/.test(m)?m:'[redacted]').slice(0,300);}
 receipt.finished_at=new Date().toISOString();
 await writeReceipt(cfg,receipt);
 console.log(JSON.stringify({case:'T2',run:cfg.run,passed:receipt.passed,close:receipt.close??null,error:receipt.error??null}));
 return receipt.passed?0:1;
}

if(process.argv[1]&&fileURLToPath(import.meta.url)===process.argv[1])process.exitCode=await main();
