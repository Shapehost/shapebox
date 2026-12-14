// TestOperationSSENativeBrowserReplay sends synthetic fixture values via stdin.
// Report only fixed stages and the browser version, never request details.
import assert from 'node:assert/strict';
import {loadBrowser} from '../../../scripts/lab/snapshot_recovery_browser.mjs';

let browser, stage='startup', passed=false;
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
  stage='load';
  await page.goto(origin,{timeout:5000});
  stage='native reconnect';
  const result=await page.evaluate(async ({project,operation})=>{
    const path='/v1/projects/'+project+'/operations/'+operation;
    const source=new EventSource(path+'/events');
    const events=[];
    let opens=0, disconnects=0;
    try {
      await new Promise((resolve,reject)=>{
        let acknowledgement;
        setTimeout(reject,15000);
        source.onopen=()=>opens++;
        source.onerror=()=>disconnects++;
        source.addEventListener('operation',event=>{
          events.push([event.lastEventId,event.data]);
          if(events.length===1){
            if(JSON.parse(event.data).revision!==0) return reject();
            acknowledgement=fetch('/observed',{signal:AbortSignal.timeout(5000)}).then(response=>{
              if(response.status!==204) throw Error();
            });
            acknowledgement.catch(reject);
          }
          if(events.length===3) resolve(acknowledgement);
        });
      });
    } finally {
      source.close();
    }
    const response=await fetch(path,{signal:AbortSignal.timeout(5000)});
    if(!response.ok) throw Error();
    const {ID,ProjectID,Status,Revision}=await response.json();
    return {opens,disconnects,events,ID,ProjectID,Status,Revision};
  },{project,operation});
  stage='event sequence';
  assert.equal(result.opens,2);
  assert.equal(result.disconnects,1);
  const encode=value=>Buffer.from(value).toString('base64url');
  for(const [revision,[id,raw]] of result.events.entries()){
    assert.equal(id,['v1',encode(project),encode(operation),revision].join(':'));
    const data=JSON.parse(raw);
    assert.deepEqual(Object.keys(data).sort(),['created_at','operation_id','revision','type']);
    assert.equal(data.operation_id,operation);
    assert.equal(data.revision,revision);
    assert.equal(data.type,revision===0?'operation.requested':'operation.transitioned');
    assert(Number.isFinite(Date.parse(data.created_at)));
  }
  stage='terminal snapshot';
  assert.equal(result.ID,operation);
  assert.equal(result.ProjectID,project);
  assert.equal(result.Status,'succeeded');
  assert.equal(result.Revision,2);
  passed=true;
} catch {
  process.exitCode=1;
} finally {
  const version=browser?.version();
  await browser?.close();
  console.log(JSON.stringify({passed,stage,version}));
}
