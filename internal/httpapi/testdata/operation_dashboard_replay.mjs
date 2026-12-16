// Use the shipped dashboard and native EventSource. Only the catalog and machine row
// are synthetic. Hold snapshot requests during the gap so polling cannot
// finish this watch before the browser actually replays the events.
import assert from 'node:assert/strict';
import {loadBrowser} from '../../../scripts/lab/snapshot_recovery_browser.mjs';

let browser, stage='startup', passed=false, release;
try {
  let input='';
  process.stdin.setEncoding('utf8');
  for await (const part of process.stdin) input+=part;
  const {origin,token,project,operation}=JSON.parse(input);
  assert.match(origin,/^http:\/\/127\.0\.0\.1:[0-9]+$/);
  const {chromium}=await loadBrowser(process.env.SHAPEBOX_PLAYWRIGHT_MODULE);
  browser=await chromium.launch({headless:true});
  const context=await browser.newContext({serviceWorkers:'block'});
  await context.addCookies([{name:'shapebox-dev',value:token,url:origin,httpOnly:true}]);
  const page=await context.newPage();
  page.setDefaultTimeout(10000);
  const projectURL=origin+'/v1/projects/'+project;
  await page.route(projectURL+'/machine-templates',route=>route.fulfill({json:{can_manage:false,templates:[]}}));
  await page.route(url=>url.origin+url.pathname===projectURL+'/machines',route=>route.fulfill({json:{machines:[{
    id:'d'.repeat(32),project_id:project,generation:1,desired_state:'running',
    observed_state:'pending',runtime_current:false,lifecycle_operation_id:operation
  }]}}));
  const barrier=new Promise(resolve=>{release=resolve;});
  let hold=false, acknowledge;
  const held=new Promise(resolve=>{acknowledge=resolve;});
  await page.route(projectURL+'/operations/'+operation,async route=>{
    if(hold){acknowledge();await barrier;}
    await route.continue();
  });
  stage='project';
  await page.goto(origin+'/');
  await page.locator('#project-select').selectOption(project);
  stage='machine';
  await page.getByRole('button',{name:'View operation',exact:true}).click();
  stage='first notification';
  await page.waitForFunction(id=>operationNotification?.id===id &&
    operationNotification.revision===0 && operationSnapshot?.revision===0 &&
    operationEvents?.refreshing===false,operation);
  const status=page.locator('#machine-operation');
  assert.match(await status.innerText(),/: pending/);
  const watch=await page.evaluateHandle(()=>operationEvents);
  assert.deepEqual(await watch.evaluate(w=>[w.revision,w.count,w.errors]),[0,1,0]);
  hold=true;
  stage='disconnect';
  assert.equal(await page.evaluate(async ()=>(await fetch('/observed',{signal:AbortSignal.timeout(5000)})).status),204);
  stage='replay';
  await page.waitForFunction(id=>operationNotification?.id===id &&
    operationNotification.revision===2,operation);
  // Count frames on the new stream from zero while retaining the
  // previous revision across the reconnect.
  assert.deepEqual(await watch.evaluate(w=>[w.revision,w.count]),[2,2]);
  stage='delayed lookup';
  let timer;
  try {
    await Promise.race([held,new Promise((_,reject)=>{timer=setTimeout(reject,5000);})]);
  } finally {
    clearTimeout(timer);
  }
  assert.match(await status.innerText(),/: pending/);
  stage='confirmed snapshot';
  release();
  await page.waitForFunction(id=>operationSnapshot?.id===id && operationSnapshot.revision===2 &&
    operationSnapshot.state==='succeeded' && operationEvents===null,operation);
  assert.ok((await status.innerText()).startsWith('Lifecycle operation '+operation+': succeeded'));
  assert.equal(await watch.evaluate(w=>w.source.readyState),2);
  await watch.dispose();
  passed=true;
} catch {
  process.exitCode=1;
} finally {
  release?.();
  const version=browser?.version();
  await browser?.close();
  console.log(JSON.stringify({passed,stage,version}));
}
