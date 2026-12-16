// TestStandaloneHostInventoryBrowser supplies one CLI observation per phase.
// Return fixed diagnostics only. Never log page text, input or exceptions.
import assert from 'node:assert/strict';
import {createInterface} from 'node:readline';
import {loadBrowser} from '../../../scripts/lab/snapshot_recovery_browser.mjs';

let browser,stage='startup';
const lines=createInterface({input:process.stdin,crlfDelay:Infinity});
const input=lines[Symbol.asyncIterator]();
async function receive(){return JSON.parse((await input.next()).value);}

try{
 const {origin,pin,email,password,viewerEmail,viewerPassword}=await receive();
 assert.match(origin,/^https:\/\/127\.0\.0\.1:[0-9]+$/);
 assert.match(pin,/^[A-Za-z0-9+/]{43}=$/);
 const {chromium}=await loadBrowser(process.env.SHAPEBOX_PLAYWRIGHT_MODULE);
 browser=await chromium.launch({headless:true,args:['--ignore-certificate-errors-spki-list='+pin]});
 const context=await browser.newContext({serviceWorkers:'block',locale:'en-US',timezoneId:'UTC'});
 let unexpected=false;
 await context.route('**/*',route=>{
  if(new URL(route.request().url()).origin===origin)return route.continue();
  unexpected=true;
  return route.abort();
 });
 const page=await context.newPage();
 page.setDefaultTimeout(8000);
 page.on('pageerror',()=>{unexpected=true;});
 stage='login';
 const session=page.waitForResponse(r=>new URL(r.url()).pathname==='/v1/session');
 await page.goto(origin+'/login');
 assert.equal((await session).status(),401);
 await page.locator('#email').fill(email);
 await page.locator('#password').fill(password);

 let initialHeartbeat,host;
 for(let step=0;step<5;step++){
  host=await receive();
  stage='inventory response';
  const refresh=page.waitForResponse(r=>new URL(r.url()).pathname==='/v1/nodes');
  await page.locator(step?'#refresh-nodes':'#submit').click();
  assert.equal((await refresh).status(),200);
  await page.locator('#admin-nodes').waitFor();
  await page.getByText('Inventory refreshed.',{exact:true}).waitFor();
  stage='CLI comparison';
  const row=page.locator('#nodes li');
  assert.equal(await row.count(),1);
  assert.equal(await row.locator('strong').textContent(),host.id);
  const fields=await row.locator('dt').evaluateAll(labels=>Object.fromEntries(
   labels.map(label=>[label.textContent,label.nextElementSibling.textContent])));
  const [heartbeat,expiry]=await page.evaluate(values=>values.map(value=>new Date(value).toLocaleString()),
    [host.last_heartbeat,host.certificate_expires_at]);
  assert.deepEqual(fields,{
   Pool:host.pool,
   State:host.state==='Ready'?'Ready — Linux microVM checks passed':'Validating — runtime validation pending',
   'Last heartbeat':heartbeat,
   Sequence:String(host.sequence),
   'Certificate expiry':expiry,
  });
  if(step===1)initialHeartbeat=fields['Last heartbeat'];
  if(step===2)assert.notEqual(fields['Last heartbeat'],initialHeartbeat);
  stage='reported capabilities';
  await row.getByText('Agent-reported capabilities (not verified)',{exact:true}).click();
  const pre=row.locator('pre');
  assert(await pre.isVisible());
  assert.equal(await pre.locator('*').count(),0);
  assert.deepEqual(JSON.parse(await pre.textContent()),host.capabilities);
  for(const [width,height] of [[1280,900],[390,844]]){
   stage='viewport '+width;
   await page.setViewportSize({width,height});
   assert(await row.evaluate(node=>document.documentElement.scrollWidth<=innerWidth &&
     [node,...node.querySelectorAll('dd,strong,summary,pre,button')].every(el=>{
      const rect=el.getBoundingClientRect();
      return rect.width>0 && rect.left>=0 && rect.right<=innerWidth && el.scrollWidth<=el.clientWidth+1;
     })));
  }
  assert.equal(unexpected,false);
  console.log('checked');
 }
 stage='ticket issue';
 const urls=[];
 const cdp=await context.newCDPSession(page);
 let writes=0;
 cdp.on('DOMStorage.domStorageItemAdded',()=>writes++);
 cdp.on('DOMStorage.domStorageItemUpdated',()=>writes++);
 await cdp.send('DOMStorage.enable');
 let issued=0,revokes=0;
 page.on('request',req=>{
  urls.push(req.url());
  if(req.method()!=='POST')return;
  const path=new URL(req.url()).pathname;
  if(path==='/v1/node-enrollments')issued++;
  if(path.startsWith('/v1/nodes/')&&path.endsWith('/revoke'))revokes++;
 });
 page.on('framenavigated',frame=>urls.push(frame.url()));
 await page.locator('#ticket-pool').fill('lab');
 await page.locator('#ticket-ttl').fill('60');
 const issuance=page.waitForResponse(r=>new URL(r.url()).pathname==='/v1/node-enrollments');
 await page.locator('#create-ticket').click();
 const response=await issuance;
 assert.equal(response.status(),200);
 assert.equal(response.request().postDataJSON().ttl_seconds,60);
 const ticket=await response.json();
 assert.match(ticket.id,/^[a-f0-9]{32}$/);
 assert.equal(ticket.pool,'lab');
 assert.equal(ticket.token_available,true);
 assert.match(ticket.token,/^[A-Za-z0-9_-]{43}$/);
 async function checkSecret(visible){
  const field=page.getByLabel('One-time enrollment token');
  assert.equal(await field.isVisible(),visible);
  assert.equal(await field.inputValue(),visible?ticket.token:'');
  assert.equal(issued,1);
  assert.equal(writes,0);
  assert(!urls.some(url=>url.includes(ticket.token)));
  assert(!JSON.stringify(await context.cookies()).includes(ticket.token));
  assert(await page.evaluate(async token=>{
   const persisted=[location.href,history.state,localStorage,sessionStorage];
   return !JSON.stringify(persisted).includes(token) &&
    !(await indexedDB.databases()).length && !(await caches.keys()).length &&
    !document.documentElement.outerHTML.includes(token) &&
    ![...document.querySelectorAll('input,textarea')].some(el=>el.id!=='ticket-secret'&&el.value.includes(token));
  },ticket.token));
 }
 stage='single display';
 await page.locator('#ticket-secret').waitFor();
 assert((await page.locator('#ticket-summary').textContent()).includes(ticket.id));
 await checkSecret(true);
 stage='ticket dismissal';
 await page.locator('#dismiss-ticket').click();
 await checkSecret(false);
 stage='ticket reload';
 await page.reload();
 await page.getByText('Inventory refreshed.',{exact:true}).waitFor();
 await checkSecret(false);
 console.log('ticket '+ticket.id);
 stage='ticket cancellation';
 assert.equal(await receive(),'cancelled');

 stage='revoke cancellation';
 await page.getByRole('button',{name:'Revoke host '+host.id,exact:true}).click();
 await page.getByRole('heading',{name:'Revoke host access?',exact:true}).waitFor();
 assert.equal(await page.locator('#revoke-description').textContent(),'Host '+host.id+' in pool '+host.pool);
 const beforeCancel=urls.length;
 await page.locator('#cancel-revoke').click();
 assert(await page.locator('#revoke-confirmation').isHidden());
 await page.evaluate(()=>new Promise(resolve=>requestAnimationFrame(()=>resolve())));
 assert.equal(urls.length,beforeCancel);
 const inventory=page.waitForResponse(r=>new URL(r.url()).pathname==='/v1/nodes');
 await page.locator('#refresh-nodes').click();
 const refreshed=await inventory;
 assert.equal(refreshed.status(),200);
 assert.deepEqual((await refreshed.json()).nodes.map(n=>[n.id,n.state]),[[host.id,'Ready']]);
 await page.getByText('Ready — Linux microVM checks passed',{exact:true}).waitFor();
 assert.equal(revokes,0);

 stage='viewer login';
 const signedOut=page.waitForResponse(r=>new URL(r.url()).pathname==='/v1/session');
 await page.locator('#logout').click();
 assert.equal((await signedOut).status(),401);
 await page.locator('#email').fill(viewerEmail);
 await page.locator('#password').fill(viewerPassword);
 const login=page.waitForResponse(r=>new URL(r.url()).pathname==='/v1/login');
 await page.locator('#submit').click();
 const viewer=await (await login).json();
 assert.equal(viewer.user.email,viewerEmail);
 assert(!viewer.user.platform_admin && viewer.csrf);
 stage='viewer controls';
 await page.locator('#projects').getByText('viewer',{exact:true}).waitFor();
 for(const selector of ['#admin-nodes','#refresh-nodes','#create-ticket','#confirm-revoke']){
  assert(await page.locator(selector).isHidden());
 }
 assert.equal(await page.locator('#nodes li').count(),0);
 assert.equal(revokes,0);
 stage='viewer authorization';
 const denied=await page.evaluate(async ({csrf,id})=>{
  const results=[];
  for(const [path,body] of [
   ['/v1/nodes',undefined],
   ['/v1/node-enrollments',{pool:'lab',ttl_seconds:60,key:crypto.randomUUID()}],
   ['/v1/nodes/'+id+'/revoke',{}],
  ]){
   const response=await fetch(path,body===undefined?{}:{
    method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:JSON.stringify(body),
   });
   results.push(response.status===403&&(await response.json()).error==='unauthorized');
  }
  return results;
 },{csrf:viewer.csrf,id:host.id});
 assert.deepEqual(denied,[true,true,true]);
 assert.equal(unexpected,false);
 console.log(browser.version());
}catch{
 console.log(stage);
 process.exitCode=1;
}finally{
 lines.close();
 await browser?.close();
}
