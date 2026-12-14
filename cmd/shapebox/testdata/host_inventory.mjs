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
 const {origin,pin,email,password}=await receive();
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

 let initialHeartbeat;
 for(let step=0;step<5;step++){
  const host=await receive();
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
 console.log(browser.version());
}catch{
 console.log(stage);
 process.exitCode=1;
}finally{
 lines.close();
 await browser?.close();
}
