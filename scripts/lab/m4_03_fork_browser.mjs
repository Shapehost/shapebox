// Run before snapshot_recovery_browser.mjs on the same fresh, private fixture.
// Only login and reads reach the fixture. The browser handles all restore POSTs.
import assert from 'node:assert/strict';
import {createHash,X509Certificate} from 'node:crypto';
import {readFile} from 'node:fs/promises';
import {dirname,join} from 'node:path';
import {loadBrowser,privatePath} from './snapshot_recovery_browser.mjs';

let stage='setup';
async function run(handoff,playwright){
 await privatePath(dirname(handoff),true);
 await privatePath(handoff);
 const h=JSON.parse(await readFile(handoff,'utf8'));
 assert.equal(h.seeded_control_plane_only,true);
 assert.match(h.origin,/^https:\/\/(127\.0\.0\.1|\[::1\]):\d+$/);
 assert.equal(h.ca_file,join(dirname(handoff),'ca.pem'));
 await privatePath(h.ca_file);
 const cert=new X509Certificate(await readFile(h.ca_file));
 const pin=createHash('sha256').update(cert.publicKey.export({type:'spki',format:'der'})).digest('base64');
 const {chromium}=await loadBrowser(playwright);
 const browser=await chromium.launch({headless:true,args:['--ignore-certificate-errors-spki-list='+pin]});
 try{
  const context=await browser.newContext({serviceWorkers:'block'});
  const base=h.origin+'/v1/projects/'+h.project_id;
  const targets=[['snapshots',h.fixture_ids.ready_snapshot],['publications',h.fixture_ids.released_publication]];
  let login=true,blocked=false,expected='',answer=null,posts=0;
  await context.route('**/*',route=>{
   const request=route.request(),url=request.url();
   if(request.method()==='GET'&&new URL(url).origin===h.origin)return route.continue();
   if(request.method()==='POST'&&url===h.origin+'/v1/login'&&login){login=false;return route.continue();}
   if(request.method()==='POST'&&url===expected){
    expected='';posts++;
    const machine={id:'a'.repeat(32),project_id:h.project_id,operation_id:'b'.repeat(32),current_operation_id:'b'.repeat(32)};
    return route.fulfill({status:202,json:answer?{machine,fork_disclosure:answer}:{machine}});
   }
   blocked=true;
   return route.abort();
  });
  const page=await context.newPage();
  page.setDefaultTimeout(10000);
  stage='login';
  await page.goto(h.origin+'/login');
  await page.locator('#email').fill(h.email);
  await page.locator('#password').fill(h.password);
  await page.locator('#submit').click();
  await page.locator('#project-select').selectOption(h.project_id);
  await page.locator('#recovery-list li').first().waitFor();
  const row=id=>page.locator('#recovery-list li').filter({has:page.locator('strong',{hasText:id})});
  const button=id=>row(id).getByRole('button',{name:'Restore',exact:true});
  async function disclosure(id){
   const value=row(id).locator('dt').filter({hasText:/^Fork disclosure$/}).locator('xpath=following-sibling::dd[1]');
   assert(await value.isVisible()&&await button(id).isVisible());
   assert(await value.evaluate(node=>node.getBoundingClientRect().bottom<=node.closest('li').querySelector('button').getBoundingClientRect().top));
   return value.innerText();
  }
  stage='template discovery';
  const linux=await page.evaluate(()=>templates[0].fork_disclosure);
  assert.match(linux.summary,/credentials and tokens/);
  assert.match(linux.summary,/SSH host keys/);
  // A fresh machine polling tick could replace the test-only template
  // between the render and click. Keep the explicit recovery refresh active.
  await page.evaluate(()=>clearTimeout(machineTimer));
  const legacy={version:1,summary:'Legacy Android template copies device identifiers and credentials. Only platform identity resets.'};
  for(const [width,height] of [[1440,900],[390,844]]){
   stage='seeded catalog '+width;
   await page.setViewportSize({width,height});
   for(const [,id] of targets){
    assert.equal(await disclosure(id),linux.summary);
    assert(await button(id).isDisabled());
    assert.match(await button(id).locator('xpath=following-sibling::p[1]').innerText(),/pinned immutable initramfs/);
   }
   for(const mode of ['linux','legacy','missing']){
    for(const [kind,id] of targets){
     stage=mode+' '+kind+' '+width;
     // Keep the real catalog intact on the server. Change only this page's
     // projection to exercise states the initramfs-less seed cannot admit.
     await page.evaluate(({mode,kind,id,legacy,linux})=>{
      for(const template of templates){
       delete template.android;
       delete template.fork_disclosure;
       if(mode==='linux')template.fork_disclosure=linux;
       if(mode==='legacy')template.android={fork_disclosure:legacy};
      }
      const key=kind==='snapshots'?'snapshot':'publication';
      recoveryData[kind].find(item=>item[key].id===id).actions.restore={eligible:true,reason:'Simulated action'};
      renderRecovery();
     },{mode,kind,id,legacy,linux});
     const summary=await disclosure(id);
     if(mode==='missing'){
      for(const phrase of ['same project','application data and credentials','Android forks','device identifiers','ADB keys','SSH host keys'])assert(summary.includes(phrase));
     }else assert.equal(summary,mode==='linux'?linux.summary:legacy.summary);
     assert(await button(id).isEnabled());
     assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
     answer=mode==='missing'?null:mode==='linux'?linux:legacy;
     expected=base+'/'+kind+'/'+id+'/restore';
     await button(id).click();
     await page.waitForFunction(()=>!recoveryBusy&&recoveryRequest===null);
     assert.equal(expected,'');
     const message=page.locator('#recovery-message');
     assert(await message.isVisible());
     assert((await message.innerText()).startsWith('Fork disclosure: '+summary+' Request accepted'));
     assert(await button(id).isDisabled());
     assert(await message.evaluate(node=>node.scrollWidth<=node.clientWidth));
     assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
    }
   }
   // Restore ordinary template discovery before measuring the next viewport.
   if(width===1440)await page.evaluate(async()=>{await refreshMachines();clearTimeout(machineTimer);await refreshRecovery();});
  }
  await context.close();
  assert.equal(blocked,false);
  assert.equal(posts,12);
  console.log('Chromium '+browser.version()+': 4 seeded refusals and 12 simulated restore notices passed.');
 }finally{await browser.close();}
}
run(...process.argv.slice(2)).catch(()=>{
 console.error('Fork browser check failed during '+stage);
 process.exitCode=1;
});
