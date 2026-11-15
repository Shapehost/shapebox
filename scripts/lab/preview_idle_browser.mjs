// Lab-only Playwright CLI code generator. Never launches a browser or contacts a host.
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';

export function validateHandoff(h) {
 const id=v=>typeof v==='string'&&/^[a-f0-9]{32}$/.test(v);
 const d=new URL(h.origin),p=new URL(h.preview_base_origin);
 if(d.protocol!=='https:'||d.hostname!=='console.control.test'||p.protocol!=='https:'||p.hostname!=='preview.test'||!d.port||!p.port||d.port===p.port||[d,p].some(u=>u.username||u.password||u.pathname!=='/'||u.search||u.hash))throw Error('invalid local origins');
 if(!id(h.project_id)||!id(h.machine_id)||!id(h.receipt_id)||!Number.isSafeInteger(h.generation)||h.generation<1||!['initial','suspended','wake'].includes(h.phase)||!Array.isArray(h.required_checks)||h.required_checks.some(v=>typeof v!=='string')||new Set(h.required_checks).size!==h.required_checks.length)throw Error('invalid handoff binding');
 if(typeof h.marker!=='string'||!/^[A-Za-z0-9_-]{1,64}$/.test(h.marker))throw Error('invalid marker');
 return h;
}

export function validateRoute(route,h,previous) {
 const id=v=>typeof v==='string'&&/^[a-f0-9]{32}$/.test(v);
 const d=route?.discovery;
 if(!id(route?.id)||!d||d.machine_id!==h.machine_id||d.project_id!==h.project_id||d.machine_generation!==h.generation||d.assignment_epoch!==1||!id(d.assignment_id)||!id(d.start_operation_id)||!route.expected_host?.match(/^[a-f0-9]{32}\.preview\.test$/))throw Error('route incarnation mismatch');
 if(previous&&(route.id===previous.id||route.expected_host===previous.expected_host||d.assignment_id===previous.discovery.assignment_id||d.start_operation_id===previous.discovery.start_operation_id))throw Error('old route reused');
 return route;
}

export function validateWSClosure(p) {
 const opened=Date.parse(p?.opened_at),closed=Date.parse(p?.closed_at),last=Date.parse(p?.last_echo_at);
 if(!p||p.path!=='/idle-ws'||p.client_max_ms!==480000||p.client_timeout!==false||!Number.isFinite(opened)||!Number.isFinite(closed)||!Number.isFinite(last)||closed<opened||last<opened||closed-last<0||closed-last>15000||closed-opened>=470000||!Number.isSafeInteger(p.echo_count)||p.echo_count<2||!Number.isInteger(p.close_code)||p.close_code<1000||p.close_code>4999||!['empty','nonempty_redacted'].includes(p.close_reason_class))throw Error('old WebSocket closure not qualified');
 return p;
}

export async function browserPhase(page,handoffPath) {
 const assert=(v,label)=>{if(!v)throw Error(label)};
 // Playwright's file upload supplies the private file without embedding its
 // credential values in executable code, command arguments, or returned logs.
 await page.evaluate(()=>{document.querySelector('#private-preview-handoff')?.remove();const n=document.createElement('input');n.type='file';n.id='private-preview-handoff';n.hidden=true;document.body.append(n)});
 await page.locator('#private-preview-handoff').setInputFiles(handoffPath);
 const h=await page.locator('#private-preview-handoff').evaluate(async n=>JSON.parse(await n.files[0].text()));
 await page.locator('#private-preview-handoff').evaluate(n=>n.remove());
 validateHandoff(h);
 assert(new URL(page.url()).origin===h.origin,'dashboard origin changed');
 const base='/v1/projects/'+h.project_id+'/machines/'+h.machine_id;
 const checks={};
 const fetchJSON=async(path,method='GET',body)=>page.evaluate(async({path,method,body})=>{
  const headers={};if(method!=='GET'){headers['Content-Type']='application/json';headers['X-CSRF-Token']=csrf;}
  const r=await fetch(path,{method,headers,body:body===undefined?undefined:JSON.stringify(body)});
  let value=null;try{value=await r.json()}catch{}return {status:r.status,value};
 },{path,method,body});
 const current=async()=>{const r=await fetchJSON('/v1/projects/'+h.project_id+'/machines');assert(r.status===200,'machine inventory denied');const m=r.value.machines.find(m=>m.id===h.machine_id);assert(m,'machine missing');return m};
 const screenshot=async(label)=>{await page.screenshot({path:'output/playwright/preview-idle-'+h.phase+'-'+label+'.png'});assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),'layout overflow')};
 const prepare=async(waking)=>{
  await page.locator('#project-select').selectOption(h.project_id);
  const row=page.locator('#machine-list > li').filter({has:page.getByText(h.machine_id,{exact:true})});
  await row.getByRole('button',{name:waking?'Wake for preview':'Web preview',exact:true}).click();
  await page.locator('#preview-port').fill('8080');
  const posts=[];
  const listener=request=>{if(request.method()==='POST'&&new URL(request.url()).pathname===base+'/previews'){const b=request.postDataJSON();posts.push({key:b.key,port:b.port});}};
  const replies=[];
  const responseListener=async response=>{if(response.request().method()==='POST'&&new URL(response.url()).pathname===base+'/previews'){try{replies.push(await response.json())}catch{}}};
  page.on('request',listener);page.on('response',responseListener);
  try{
   await page.getByRole('button',{name:'Prepare preview',exact:true}).click();
   await page.locator('#preview-open').waitFor({state:'visible'});
   await page.waitForFunction(()=>!document.getElementById('preview-open').disabled,{},{timeout:110000});
  }finally{page.off('request',listener);page.off('response',responseListener)}
  const rec=await page.evaluate(()=>({route:previewPanel.route,origin:new URL(document.getElementById('preview-open-form').action).origin}));
  validateRoute(rec.route,h);
  if(waking){assert(posts.length===2&&posts[0].key===posts[1].key&&posts[0].port===posts[1].port,'wake did not reuse exact create identity');assert(replies.some(r=>r.status==='resuming'),'actual preview create did not admit wake');checks.dashboard_prepare_woke=true;checks.same_key_retry=true;}
  return rec;
 };
 const openPreview=async()=>{
  const pending=page.context().waitForEvent('page',{timeout:15000});await page.getByRole('button',{name:'Open preview',exact:true}).click();const guest=await pending;
  await guest.waitForLoadState('domcontentloaded');await guest.waitForFunction(marker=>document.body.innerText.trim()===marker,h.marker,{timeout:15000});return guest;
 };
 const wsOpen=async guest=>guest.evaluate(async marker=>{
  return await new Promise(resolve=>{
   const w=new WebSocket(location.origin.replace('https:','wss:')+'/idle-ws');
   const observation={opened_at:null,last_echo_at:null,closed_at:null,echo_count:0,close_code:null,close_reason_class:null,client_timeout:false,client_max_ms:480000,path:'/idle-ws'};
   window.__idlePreviewWS={socket:w,observation};let first=true,interval;
   const failTimer=setTimeout(()=>{observation.client_timeout=true;w.close();resolve(false)},10000);
   const hardTimer=setTimeout(()=>{observation.client_timeout=true;w.close()},480000);
   w.onopen=()=>{observation.opened_at=new Date().toISOString();w.send('idle-proof');interval=setInterval(()=>{if(w.readyState===WebSocket.OPEN)w.send('idle-proof')},5000)};
   w.onmessage=e=>{if(e.data!==marker+':idle-proof'){w.close();resolve(false);return}observation.last_echo_at=new Date().toISOString();observation.echo_count++;if(first){first=false;clearTimeout(failTimer);resolve(true)}};
   w.onclose=e=>{clearTimeout(failTimer);clearTimeout(hardTimer);clearInterval(interval);observation.closed_at=new Date().toISOString();observation.close_code=e.code;observation.close_reason_class=e.reason?'nonempty_redacted':'empty';if(first)resolve(false)};
   w.onerror=()=>{if(first){clearTimeout(failTimer);resolve(false)}};
  });
 },h.marker);
 const wsObservation=async guest=>guest.evaluate(()=>window.__idlePreviewWS?.observation);
 const wsDenied=async guest=>guest.evaluate(async()=>await new Promise(resolve=>{let opened=false;const w=new WebSocket(location.origin.replace('https:','wss:')+'/idle-ws');const timer=setTimeout(()=>{w.close();resolve(false)},8000);w.onopen=()=>{opened=true;w.close()};w.onclose=()=>{clearTimeout(timer);resolve(!opened)};w.onerror=()=>{};}));
 let route,receiptOrigin,wsProof;
 if(h.phase==='initial'){
  assert(!await page.evaluate(()=>!!window.__idlePreviewProof),'initial context already used');
  if(await page.getByRole('button',{name:'Sign in',exact:true}).isVisible()){
   await page.getByRole('textbox',{name:'Email',exact:true}).fill(h.email);await page.getByRole('textbox',{name:'Password',exact:true}).fill(h.password);await page.getByRole('button',{name:'Sign in',exact:true}).click();await page.getByRole('button',{name:'Sign out',exact:true}).waitFor();
  }
  const session=await fetchJSON('/v1/session');assert(session.status===200,'session unavailable');
  const created=await prepare(false);route=created.route;receiptOrigin=created.origin;
  const guest=await openPreview();assert(new URL(guest.url()).origin===created.origin,'preview host mismatch');await guest.screenshot({path:'output/playwright/preview-idle-initial-app.png'});checks.http_guest_marker=true;assert(await wsOpen(guest),'preview websocket echo failed');checks.ws_echo=true;
  const unused=await fetchJSON(base+'/previews/'+route.id+'/bootstrap-tickets','POST',{});assert(unused.status===201&&typeof unused.value.ticket==='string','unused ticket unavailable');
  await page.evaluate(({route,origin,unused,user,sessionCSRF})=>{window.__idlePreviewProof={route,origin,unused,user,sessionCSRF};},{route,origin:created.origin,unused:unused.value,user:session.value.user.id,sessionCSRF:session.value.csrf});checks.unused_old_ticket_retained=true;
  await page.setViewportSize({width:1440,height:1000});await page.locator('#preview-panel').scrollIntoViewIfNeeded();await screenshot('desktop');checks.desktop=true;
  await page.setViewportSize({width:390,height:844});await screenshot('mobile');checks.mobile=true;wsProof=await wsObservation(guest);
 } else {
  const retained=await page.evaluate(()=>window.__idlePreviewProof?{route:window.__idlePreviewProof.route,origin:window.__idlePreviewProof.origin,user:window.__idlePreviewProof.user}:null);
  assert(retained,'initial browser context lost');assert(h.previous_route?.route_id===retained.route.id&&h.previous_route?.preview_host===new URL(retained.origin).hostname,'prior receipt binding changed');route=retained.route;receiptOrigin=retained.origin;
  const session=await fetchJSON('/v1/session');assert(session.status===200&&session.value.user.id===retained.user&&await page.evaluate(v=>window.__idlePreviewProof.sessionCSRF===v,session.value.csrf),'original browser authorization changed');checks.same_auth_context=true;
  const guest=page.context().pages().find(p=>{try{return new URL(p.url()).origin===retained.origin}catch{return false}});assert(guest,'original preview tab lost');
  if(h.phase==='suspended'){
   const before=await current();assert(before.desired_state==='suspended'&&before.observed_state==='suspended'&&before.generation===h.generation,'machine not suspended');
   wsProof=await wsObservation(guest);validateWSClosure(wsProof);checks.old_ws_closed=true;
   const ticket=await fetchJSON(base+'/previews/'+route.id+'/bootstrap-tickets','POST',{});assert([403,409].includes(ticket.status),'old route issued ticket');checks.old_route_ticket_denied=true;
   const cookie=(await page.context().cookies(retained.origin)).find(c=>c.name==='__Host-agents-cloud-preview');assert(cookie&&cookie.expires>Date.now()/1000,'old preview cookie expired before negative');
   const status=await guest.evaluate(async()=>{const r=await fetch('/',{cache:'no-store'});return r.status});assert([401,403,409].includes(status),'old cookie HTTP accepted');checks.old_cookie_http_denied=true;
   assert(await wsDenied(guest),'old cookie websocket accepted');checks.old_cookie_ws_denied=true;
   // A real cross-origin POST from the original dashboard retains exact Origin.
   // This old ticket is expired by the natural >60s idle boundary; it is not an
   // independent proof of an incarnation fence.
   const deniedResponse=page.context().waitForEvent('response',{predicate:r=>r.request().method()==='POST'&&new URL(r.url()).origin===retained.origin&&new URL(r.url()).pathname==='/_agents/bootstrap',timeout:15000});
   const popupPromise=page.context().waitForEvent('page',{timeout:15000});
   await page.evaluate(()=>{const v=window.__idlePreviewProof.unused;const form=document.createElement('form');form.method='POST';form.action=v.bootstrap_url;form.target='_blank';form.rel='noopener';const input=document.createElement('input');input.type='hidden';input.name='token';input.value=v.ticket;form.append(input);document.body.append(form);form.submit();form.remove();window.__idlePreviewProof.unused=null;});
   const deniedPage=await popupPromise;assert([401,403].includes((await deniedResponse).status()),'old bootstrap not refused by authority');await deniedPage.waitForLoadState('domcontentloaded');assert(!(await deniedPage.locator('body').innerText()).includes(h.marker),'old bootstrap returned app');await deniedPage.close();checks.old_bootstrap_denied=true;
   const viewerContext=await page.context().browser().newContext({ignoreHTTPSErrors:true});
   try{const v=await viewerContext.newPage();await v.goto(h.origin);await v.getByRole('textbox',{name:'Email',exact:true}).fill(h.viewer_email);await v.getByRole('textbox',{name:'Password',exact:true}).fill(h.password);await v.getByRole('button',{name:'Sign in',exact:true}).click();await v.getByRole('button',{name:'Sign out',exact:true}).waitFor();const code=await v.evaluate(async base=>{const r=await fetch(base+'/previews',{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:JSON.stringify({key:crypto.randomUUID(),port:8080})});return r.status},base);assert(code===403,'viewer wake accepted');checks.viewer_denied=true;}finally{await viewerContext.close()}
   const foreign=await fetchJSON('/v1/projects/'+h.other_project_id+'/machines/'+h.machine_id+'/previews','POST',{key:h.receipt_id+'-foreign',port:8080});assert([403,404].includes(foreign.status),'foreign project wake accepted');checks.foreign_project_denied=true;
   const after=await current();assert(after.desired_state==='suspended'&&after.observed_state==='suspended'&&after.generation===before.generation&&after.current_operation_id===before.current_operation_id,'negative access changed machine');checks.still_suspended=true;
  }else{
   const created=await prepare(true);validateRoute(created.route,h,retained.route);assert(created.origin!==retained.origin,'old origin reused');route=created.route;receiptOrigin=created.origin;checks.current_generation_route=true;
   const fresh=await openPreview();checks.new_bootstrap=true;await fresh.screenshot({path:'output/playwright/preview-idle-wake-app.png'});checks.current_http_guest_marker=true;assert(await wsOpen(fresh),'fresh websocket failed');checks.current_ws_echo=true;
   const old=await fetchJSON(base+'/previews/'+retained.route.id+'/bootstrap-tickets','POST',{});assert([403,409].includes(old.status),'old route revived');const oldGet=await fetchJSON(base+'/previews/'+retained.route.id);assert([403,409].includes(oldGet.status),'old route GET revived');const oldCookieMetadata=(await page.context().cookies(retained.origin)).find(c=>c.name==='__Host-agents-cloud-preview');assert(oldCookieMetadata&&oldCookieMetadata.expires>Date.now()/1000,'old preview cookie expired before post-resume negative');const oldCookie=await guest.evaluate(async()=>{const r=await fetch('/',{cache:'no-store'});return r.status});assert([401,403,409].includes(oldCookie),'old cookie revived after resume');checks.old_route_still_denied=true;
   await page.setViewportSize({width:390,height:844});await page.locator('#preview-panel').scrollIntoViewIfNeeded();await screenshot('mobile');checks.mobile=true;wsProof=await wsObservation(fresh);
  }
 }
 // The root browser operator audits console output and images before accepting
 // this candidate receipt; this driver never claims unseen console evidence.
 const binding={project_id:h.project_id,machine_id:h.machine_id,generation:h.generation,phase:h.phase,receipt_id:h.receipt_id};
 return {...binding,route_id:route.id,preview_host:new URL(receiptOrigin).hostname,ws_observation:wsProof,checks,operator_checks_required:h.required_checks.filter(k=>checks[k]!==true)};
}

export function makeRunCode(handoffPath) {
 if(!path.isAbsolute(handoffPath))throw Error('absolute private handoff required');
 return `async (page) => { const validateHandoff = ${validateHandoff.toString()}; const validateRoute = ${validateRoute.toString()}; const validateWSClosure = ${validateWSClosure.toString()}; return await (${browserPhase.toString()})(page, ${JSON.stringify(handoffPath)}); }`;
}
if(process.argv[1]&&fileURLToPath(import.meta.url)===path.resolve(process.argv[1])){
 try {
 const args=process.argv.slice(2);if(args.length!==4||args[0]!=='--handoff'||args[2]!=='--code-file')throw Error('usage: --handoff PRIVATE_FILE --code-file NEW_PRIVATE_FILE');
 if(!path.isAbsolute(args[3]))throw Error('absolute code file required');
 const input=fs.lstatSync(args[1]),parent=fs.lstatSync(path.dirname(args[3]));
 if(!input.isFile()||input.isSymbolicLink()||input.uid!==process.geteuid()||(input.mode&0o777)!==0o600||input.size>8192||!parent.isDirectory()||parent.isSymbolicLink()||parent.uid!==process.geteuid()||(parent.mode&0o777)!==0o700)throw Error('unsafe private paths');
 validateHandoff(JSON.parse(fs.readFileSync(args[1],'utf8')));
 fs.writeFileSync(args[3],makeRunCode(args[1]),{flag:'wx',mode:0o600});
 console.log('Private Playwright CLI code prepared; inspect candidate receipt and console before acceptance.');
 } catch { console.error('Private preview browser preparation failed');process.exitCode=1; }
}
