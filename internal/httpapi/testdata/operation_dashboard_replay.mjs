// Use the shipped dashboard and native EventSource. The catalog, machine row
// and initial malformed replay are synthetic. Hold snapshot requests during
// the gap so polling cannot finish before the browser replays the events.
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
  // The server emits valid timestamps. Supply a duplicate over the native
  // EventSource transport that Date.parse could normalize into March.
  const cursor='v1:'+Buffer.from(project).toString('base64url')+':'+Buffer.from(operation).toString('base64url')+':0';
  const frame=created_at=>'event: operation\nid: '+cursor+'\ndata: '+JSON.stringify({
    operation_id:operation,revision:0,type:'operation.requested',created_at
  })+'\n\n';
  let initial;
  await page.route(projectURL+'/operations/'+operation+'/events',async route=>{
    initial=await page.evaluateHandle(()=>{
      const sample={watch:operationEvents};
      // Run after the dashboard handler but before its asynchronous GET
      // can settle. A snapshot from the first valid event cannot suffice.
      sample.watch.source.addEventListener('operation',()=>{
        if(sample.watch.count===2)sample.atDuplicate=operationSnapshot;
      });
      return sample;
    });
    await route.fulfill({contentType:'text/event-stream',body:
      frame('2024-02-29T12:00:00.123456Z')+frame('2026-02-30T12:00:00Z')});
  },{times:1});
  stage='machine';
  await page.getByRole('button',{name:'View operation',exact:true}).click();
  stage='invalid duplicate';
  await page.waitForFunction(()=>operationEvents===null &&
    eventNotice.includes('history could not be verified'));
  await page.waitForFunction(({watch,atDuplicate})=>watch.source.readyState===EventSource.CLOSED &&
    atDuplicate?.revision===0 && operationSnapshot!==atDuplicate &&
    operationSnapshot?.id===watch.operation && operationSnapshot.revision===0 &&
    operationSnapshot.state==='pending' && operationNotification?.revision===0,initial);
  assert.deepEqual(await initial.evaluate(({watch})=>[watch.revision,watch.count]),[0,2]);
  assert.match(await page.locator('#machine-message').innerText(),/history could not be verified/);
  await initial.dispose();
  stage='manual refresh';
  await page.locator('#refresh-machines').click();
  stage='first notification';
  // The old notification and snapshot can still show revision zero.
  // Wait for the replacement stream itself to receive its first frame.
  await page.waitForFunction(id=>operationNotification?.id===id &&
    operationNotification.revision===0 && operationSnapshot?.revision===0 &&
    operationEvents?.operation===id && operationEvents.revision===0 &&
    operationEvents.count===1 && operationEvents.refreshing===false,operation);
  const status=page.locator('#machine-operation');
  assert.match(await status.innerText(),/: pending/);
  assert.equal(await page.evaluate(()=>eventNotice),'');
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
  const terminal=page.waitForResponse(response=>
    response.url()===projectURL+'/operations/'+operation && response.request().method()==='GET');
  release();
  const response=await terminal;
  assert.equal(response.status(),200);
  const {ID,ProjectID,Status,Revision}=await response.json();
  assert.deepEqual([ID,ProjectID,Status,Revision],[operation,project,'succeeded',2]);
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
