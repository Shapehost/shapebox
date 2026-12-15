import assert from 'node:assert/strict';
import {createInterface} from 'node:readline';
import {loadBrowser} from '../../../scripts/lab/snapshot_recovery_browser.mjs';

let browser,stage='startup';
const lines=createInterface({input:process.stdin,crlfDelay:Infinity});
const input=lines[Symbol.asyncIterator]();
async function receive(){return JSON.parse((await input.next()).value);}

try{
 const {origin,pin,email,password,project,owner,target,disabled}=await receive();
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
 await page.locator('#submit').click();
 const field=name=>page.locator('#membership-'+name);
 const select=id=>field('user').selectOption(id);
 let writes=0;
 page.on('request',req=>{
  if(req.method()==='POST' && new URL(req.url()).pathname.startsWith('/v1/admin/'))writes++;
 });
 stage='inventory';
 await field('open').click();
 await field('project').selectOption(project);
 await field('members').getByText(/owner@example\.test/).first().waitFor();
 stage='owner and disabled guards';
 await select(owner);
 assert(await field('remove').isDisabled());
 await field('role').selectOption('viewer');
 assert(await field('save').isDisabled());
 await select(disabled);
 assert(await field('save').isDisabled());
 assert(await field('remove').isEnabled());
 const checkpoint=async()=>{
  console.log('checked');
  assert.equal(await receive(),true);
 };
 stage='cancel';
 await select(target);
 await field('save').click();
 await field('cancel').click();
 await checkpoint();
 assert.equal(writes,0);
 for(const [index,role] of ['viewer','operator',''].entries()){
  stage='review '+index;
  await select(target);
  if(role)await field('role').selectOption(role);
  await field(role?'save':'remove').click();
  const description=await field('description').textContent();
  for(const text of [project,target,'target@example.test',role||'operator'])assert(description.includes(text));
  assert.equal(writes,index);
  stage='confirm '+index;
  const path='/v1/admin/projects/'+project+'/members/'+target+(role?'':'/remove');
  const response=page.waitForResponse(r=>new URL(r.url()).pathname===path && r.request().method()==='POST');
  await field('confirm').click();
  const status=(await response).status();
  stage='receipt '+index+' HTTP '+status;
  assert.equal(status,200);
  await field('status').getByText(role?'Membership saved.':'Membership removed.',{exact:true}).waitFor();
  assert.equal(await field('user').inputValue(),'');
  const text=await field('members').textContent();
  assert.equal(text.includes('target@example.test'),Boolean(role));
  if(role)assert((await field('members').locator('li').filter({hasText:'target@example.test'}).textContent()).endsWith(role));
  await checkpoint();
  assert.equal(writes,index+1);
 }
 stage='concurrent role change';
 await select(target);
 await field('save').click();
 await field('confirmation').waitFor();
 // The CLI grants operator after the browser has reviewed an absent account.
 await checkpoint();
 const conflict=page.waitForResponse(r=>new URL(r.url()).pathname==='/v1/admin/projects/'+project+'/members/'+target);
 await field('confirm').click();
 assert.equal((await conflict).status(),409);
 await field('status').getByText(/Membership conflict/).waitFor();
 assert(await field('save').isDisabled());
 await checkpoint();
 assert.equal(writes,4);
 stage='ordinary login';
 await Promise.all([page.waitForNavigation(),page.locator('#logout').click()]);
 await page.locator('#email').fill('owner@example.test');
 await page.locator('#password').fill(password);
 await page.locator('#submit').click();
 await page.locator('#workspace').waitFor();
 assert(await page.locator('#admin-memberships').isHidden());
 assert.equal(await field('members').textContent(),'');
 assert.equal(await page.evaluate(async ()=>(await fetch('/v1/admin/users')).status),401);
 assert.equal(unexpected,false);
 console.log(browser.version());
}catch{
 console.log(stage);
 process.exitCode=1;
}finally{
 lines.close();
 await browser?.close();
}
