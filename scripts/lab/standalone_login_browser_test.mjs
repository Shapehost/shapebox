// The shipped dashboard runs in Chromium. Every request is fulfilled in
// memory with fixture data, including the first administrator's sign-in.
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {loadBrowser} from './snapshot_recovery_browser.mjs';

const origin='https://standalone.example.test';
const files=new URL('../../internal/httpapi/',import.meta.url);
const assets=readFileSync(new URL('assets.go',files),'utf8');
function literal(name){
 const part=assets.split('const '+name+' = `')[1];
 assert(part,'missing dashboard asset '+name);
 return part.split('`')[0];
}
function asset(path){
 if(path==='/setup')return {contentType:'text/html',body:literal('page')};
 if(path==='/app.css')return {contentType:'text/css',body:literal('styles')};
 if(path==='/app.js')return {contentType:'text/javascript',body:literal('script')};
 if(path==='/favicon.ico')return {status:204};
 const module=/^\/([a-z-]+)\.js$/.exec(path);
 if(module||/^\/vendor\/[\w./-]+\.(js|css)$/.test(path)){
  const file=module?module[1].replaceAll('-','_')+'.js':path.slice(1);
  return {contentType:file.endsWith('.css')?'text/css':'text/javascript',body:readFileSync(new URL(file,files))};
 }
}

test('standalone Chromium setup returns to local login after a password change',async t=>{
 const {chromium}=await loadBrowser(process.env.SHAPEBOX_PLAYWRIGHT_MODULE);
 const browser=await chromium.launch({headless:true});
 t.after(()=>browser.close());
 t.diagnostic('Chromium '+browser.version());
 const context=await browser.newContext({serviceWorkers:'block'});
 const page=await context.newPage();
 page.setDefaultTimeout(5000);
 const posts=[],unexpected=[],errors=[],documents=[];
 const email='admin@example.test',initial='fixture first password',replacement='fixture second password';
 const session={user:{id:'a'.repeat(32),email,platform_admin:true},csrf:'fixture'};
 const project={id:'b'.repeat(32),name:'Fixture project',role:'owner'};
 page.on('pageerror',error=>errors.push(error.name));
 await context.route('**/*',async route=>{
  const req=route.request(),url=new URL(req.url()),path=url.pathname;
  if(url.origin!==origin){unexpected.push('outside fixture');return route.abort();}
  if(req.resourceType()==='document')documents.push(path);
  if(req.method()==='GET'){
   const response=asset(path);
   if(response)return route.fulfill(response);
   if(path==='/v1/session')return route.fulfill({status:401,json:{error:'unauthorized'}});
   if(path==='/v1/oidc/config')return route.fulfill({json:{enabled:false}});
   if(path==='/v1/projects')return route.fulfill({json:{projects:[project]}});
   if(path==='/v1/nodes')return route.fulfill({json:{nodes:[]}});
  }
  if(req.method()==='POST'){
   posts.push({path,body:req.postDataJSON()});
   if(path==='/v1/bootstrap'&&posts.length===1)return route.fulfill({status:400,json:{error:'invalid_request'}});
   if(path==='/v1/bootstrap'||path==='/v1/login')return route.fulfill({json:session});
   if(path==='/v1/account/password')return route.fulfill({status:204});
  }
  unexpected.push(path);
  return route.abort();
 });
 await page.goto(origin+'/setup');
 const fill=(id,value)=>page.locator('#'+id).fill(value);
 const submit=page.locator('#submit');
 await fill('email',email);
 await fill('password',initial);
 await fill('token','fixture token');
 await fill('project',project.name);
 await submit.click();
 await page.getByText('Check the supplied values and try again.',{exact:true}).waitFor();
 assert.equal(await submit.textContent(),'Create workspace');
 assert.equal(await page.locator('#token').isVisible(),true);
 await fill('token','corrected fixture token');
 await submit.click();
 await page.locator('#projects li').waitFor();
 await page.getByText('Change password',{exact:true}).click();
 await fill('account-current',initial);
 await fill('account-new',replacement);
 await fill('account-confirm',replacement);
 await page.locator('#account-change').click();
 await page.waitForURL(origin+'/login');
 await page.getByText('Password changed. All sessions were signed out. Sign in with your new password.',{exact:true}).waitFor();
 assert.equal(await submit.textContent(),'Sign in');
 assert.equal(await page.locator('#password').getAttribute('autocomplete'),'current-password');
 assert.equal(await page.locator('#oidc-login').isHidden(),true);
 for(const id of ['token','project']){
  const input=page.locator('#'+id);
  assert.equal(await input.isHidden(),true);
  assert.equal(await input.evaluate(el=>el.required),false);
  assert.equal(await input.inputValue(),'');
 }
 for(const id of ['password','account-current','account-new','account-confirm'])
  assert.equal(await page.locator('#'+id).inputValue(),'');
 await fill('email',email);
 await fill('password',replacement);
 await submit.click();
 await page.locator('#projects li').waitFor();
 assert.equal(page.url(),origin+'/');
 assert.equal(await page.locator('#projects li strong').textContent(),project.name);
 assert.deepEqual(documents,['/setup']);
 assert.deepEqual(posts.map(p=>p.path),['/v1/bootstrap','/v1/bootstrap','/v1/account/password','/v1/login']);
 assert.deepEqual(posts[1].body,{email,password:initial,token:'corrected fixture token',project:project.name});
 assert.deepEqual(posts[2].body,{current_password:initial,new_password:replacement});
 assert.deepEqual(posts[3].body,{email,password:replacement});
 assert.deepEqual(unexpected,[]);
 assert.deepEqual(errors,[]);
});
