// Driven by TestStandaloneAdministratorBrowser. All fixture inputs arrive
// over stdin. Never print Playwright errors or request/response data.
import {createHash,X509Certificate} from 'node:crypto';
import assert from 'node:assert/strict';
import {loadBrowser} from '../../../scripts/lab/snapshot_recovery_browser.mjs';

let browser,stage='startup',passed=false;
try{
 let input='';
 process.stdin.setEncoding('utf8');
 for await(const part of process.stdin)input+=part;
 const {origin,pin:provided,certificate,token,email,initial,replacement,project='First local project'}=JSON.parse(input);
 const pin=certificate?createHash('sha256').update(new X509Certificate(certificate).publicKey.export({type:'spki',format:'der'})).digest('base64'):provided;
 assert.match(origin,/^https:\/\/(?:127\.0\.0\.1|localhost):[0-9]+$/);
 assert.match(pin,/^[A-Za-z0-9+/]{43}=$/);
 const {chromium}=await loadBrowser(process.env.SHAPEBOX_PLAYWRIGHT_MODULE);
 browser=await chromium.launch({headless:true,args:['--ignore-certificate-errors-spki-list='+pin]});
 let unexpected=false;
 async function open(path){
  const context=await browser.newContext({serviceWorkers:'block'});
  await context.route('**/*',route=>{
   const url=new URL(route.request().url());
   if(url.origin===origin&&!url.pathname.startsWith('/vendor/novnc/'))return route.continue();
   unexpected=true;
   return route.abort();
  });
  const page=await context.newPage();
  page.setDefaultTimeout(8000);
  page.on('pageerror',()=>{unexpected=true;});
  stage='load '+path;
  const session=response(page,'/v1/session');
  await page.goto(origin+path);
  stage='initial session '+path;
  assert.equal((await session).status(),401);
  return page;
 }
 function response(page,path){
  return page.waitForResponse(r=>new URL(r.url()).pathname===path);
 }
 async function signIn(page,password,setup=false){
  const form=setup?'setup':password===replacement?'new password login':'second login';
  stage=form+' inputs';
  await page.locator('#email').fill(email);
  await page.locator('#password').fill(password);
  if(setup){
   await page.locator('#token').fill(token);
   await page.locator('#project').fill(project);
  }
  const action=response(page,setup?'/v1/bootstrap':'/v1/login');
  const inventory=response(page,'/v1/nodes');
  await page.locator('#submit').click();
  stage=form+' response';
  assert.equal((await action).status(),200);
  stage=form+' inventory';
  assert.equal((await inventory).status(),200);
  stage=form+' admin panel';
  await page.locator('#admin-nodes').waitFor();
  stage=form+' project';
  assert.equal(await page.locator('#projects li strong').textContent(),project);
  stage=form+' role';
  assert.equal(await page.locator('#projects li span').textContent(),'owner');
  assert.equal(await page.locator('#oidc-login').isHidden(),true);
  await page.getByText('No hosts have enrolled.',{exact:true}).waitFor();
 }
 const first=await open('/setup');
 await signIn(first,initial,true);
 const second=await open('/login');
 await signIn(second,initial);
 stage='password change';
 await first.getByText('Change password',{exact:true}).click();
 await first.locator('#account-current').fill(initial);
 await first.locator('#account-new').fill(replacement);
 await first.locator('#account-confirm').fill(replacement);
 const changed=response(first,'/v1/account/password');
 await first.locator('#account-change').click();
 assert.equal((await changed).status(),204);
 await first.waitForURL(origin+'/login');
 await first.locator('#auth-form').waitFor();
 assert.equal(await first.locator('#submit').textContent(),'Sign in');
 for(const id of ['token','project','password','account-current','account-new','account-confirm']){
  assert.equal(await first.locator('#'+id).inputValue(),'');
 }
 stage='second session refresh';
 const refreshed=response(second,'/v1/nodes');
 await second.locator('#refresh-nodes').click();
 assert.equal((await refreshed).status(),401);
 await second.locator('#auth-form').waitFor();
 assert.equal(await second.locator('#admin-nodes').isHidden(),true);
 assert.equal(await second.locator('#projects li').count(),0);
 await signIn(first,replacement);
 stage='logout';
 const loggedOut=response(first,'/v1/logout');
 const signedOut=response(first,'/v1/session');
 await first.locator('#logout').click();
 assert.equal((await loggedOut).status(),204);
 assert.equal((await signedOut).status(),401);
 await first.locator('#auth-form').waitFor();
 assert.equal(await first.locator('#workspace').isHidden(),true);
 assert.equal(unexpected,false);
 passed=true;
}catch(error){
 if(error?.code==='ERR_ASSERTION' && Number.isInteger(error.actual))stage+=' received '+error.actual;
 else if(error?.name==='TimeoutError')stage+=' timeout';
 else if(error?.code==='ERR_ASSERTION')stage+=' mismatch';
 else if(error?.message?.includes('ERR_CERT'))stage+=' certificate';
 process.exitCode=1;
}finally{
 const version=browser?.version();
 await browser?.close();
 process.stdout.write(JSON.stringify({version,stage,passed}));
}
