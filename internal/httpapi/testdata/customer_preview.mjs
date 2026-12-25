// Exercise the shipped dashboard's native cross-site form submission. The
// fixture supplies only loopback listeners and the two ephemeral TLS pins.
import assert from 'node:assert/strict';
import {loadBrowser} from '../../../scripts/lab/snapshot_recovery_browser.mjs';

let browser, stage='startup', passed=false, requestKey;
try {
  let input='';
  process.stdin.setEncoding('utf8');
  for await (const part of process.stdin) input+=part;
  const {dashboardAddr,gatewayAddr,pins,token,project,machine,host}=JSON.parse(input);
  for (const address of [dashboardAddr,gatewayAddr]) {
    assert.match(address,/^127\.0\.0\.1:[1-9]\d{0,4}$/);
    assert.ok(Number(address.split(':')[1])<=65535);
  }
  if(host)assert.match(host,/^[a-f0-9]{32}\.apps\.example\.org$/);
  assert.ok(Array.isArray(pins) && pins.length===2 && pins[0]!==pins[1]);
  for (const pin of pins) {
    assert.match(pin,/^[A-Za-z0-9+/]{43}=$/);
    assert.equal(Buffer.from(pin,'base64').toString('base64'),pin);
  }
  const dashboard='https://console.example.com';
  let preview;
  const {chromium}=await loadBrowser(process.env.SHAPEBOX_PLAYWRIGHT_MODULE);
  browser=await chromium.launch({headless:true,args:[
    '--no-proxy-server',
    '--host-resolver-rules=MAP console.example.com '+dashboardAddr+', MAP '+(host||'*.apps.example.org')+' '+gatewayAddr+', MAP * ~NOTFOUND',
    '--ignore-certificate-errors-spki-list='+pins.join(','),
  ]});
  const context=await browser.newContext({serviceWorkers:'block'});
  context.setDefaultTimeout(10000);
  await context.route('**/*',route=>{
    const {origin}=new URL(route.request().url());
    return origin===dashboard || origin===preview ? route.continue() : route.abort();
  });
  await context.routeWebSocket('**/*',socket=>socket.close());
  await context.addCookies([{name:'__Host-shapebox',value:token,url:dashboard+'/',
    secure:true,httpOnly:true,sameSite:'Lax'}]);
  stage='dashboard';
  const page=await context.newPage();
  await page.goto(dashboard+'/');
  await page.waitForFunction(()=>csrf && previewEnabled && window.AgentsPreviewUI && !el('workspace').hidden);

  stage='project';
  await page.locator('#project-select').selectOption(project);
  stage='machine';
  const row=page.locator('#machine-list > li').filter({has:page.getByText(machine,{exact:true})});
  await row.getByRole('button',{name:'Web preview',exact:true}).click();
  stage='prepare';
  await page.locator('#preview-port').fill('8080');
  // Leave the shipped panel untouched for fresh admission.
  const panel=await page.evaluateHandle(replay=>{
    if(replay)previewPanel.pending={key:'first',port:8080};
    return previewPanel;
  },Boolean(host));
  const endpoint=dashboard+'/v1/projects/'+project+'/machines/'+machine+'/previews';
  const [created]=await Promise.all([
    page.waitForResponse(r=>r.url()===endpoint && r.request().method()==='POST'),
    page.locator('#preview-prepare').click(),
  ]);
  assert.equal(created.status(),202);
  const admitted=await created.json();
  assert.equal(admitted.replayed,Boolean(host));
  const selected=admitted.preview.expected_host;
  assert.match(selected,/^[a-f0-9]{32}\.apps\.example\.org$/);
  requestKey=created.request().postDataJSON().key;
  if(host){
    assert.equal(selected,host);
    assert.equal(requestKey,'first');
  }else assert.match(requestKey,/^[a-f0-9]{32}$/);
  preview='https://'+selected+':8443';
  assert.equal(admitted.origin,preview);
  const bootstrap=preview+'/_agents/bootstrap';
  await page.waitForFunction(()=>!el('preview-open').disabled);
  assert.equal(await page.locator('#preview-open-form').getAttribute('action'),bootstrap);
  const ticket=await panel.evaluate(ui=>ui.ticket===el('preview-ticket').value ? ui.ticket : null);
  assert.ok(ticket);

  if(host){
    stage='alternate port';
    // Serve only the fixture page locally. Chromium supplies the Origin on
    // the native POST to the same loopback gateway as the shipped form.
    const alternate=dashboard+':9443';
    const probe=await context.newPage();
    await probe.route(alternate+'/',route=>route.fulfill({
      contentType:'text/html',body:'<!doctype html><body></body>',
    }),{times:1});
    await probe.goto(alternate+'/');
    await probe.evaluate(({bootstrap,ticket})=>{
      const form=document.createElement('form');
      form.method='post';
      form.action=bootstrap;
      const input=document.createElement('input');
      input.type='hidden';
      input.name='token';
      input.value=ticket;
      const submit=document.createElement('button');
      submit.textContent='Submit';
      form.append(input,submit);
      document.body.append(form);
    },{bootstrap,ticket});
    const [denied]=await Promise.all([
      probe.waitForResponse(r=>r.url()===bootstrap && r.request().isNavigationRequest()),
      probe.locator('button').click(),
    ]);
    const request=denied.request();
    assert.equal(request.method(),'POST');
    assert.equal(await request.headerValue('origin'),alternate);
    assert.equal(await request.headerValue('content-type'),'application/x-www-form-urlencoded');
    assert.equal(await request.headerValue('cookie'),null);
    const body=new URLSearchParams(request.postData());
    assert.deepEqual([...body.keys()],['token']);
    assert.ok(body.get('token')===ticket);
    assert.equal(denied.status(),403);
    assert.equal(await denied.headerValue('set-cookie'),null);
    assert.equal(await denied.headerValue('location'),null);
    assert.deepEqual(await context.cookies(preview),[]);
    await probe.close();
  }

  stage='submit';
  const [popup,post]=await Promise.all([
    context.waitForEvent('page'),
    context.waitForEvent('request',req=>req.url()===bootstrap && req.isNavigationRequest()),
    page.locator('#preview-open').click(),
  ]);
  assert.equal(post.method(),'POST');
  assert.equal(await post.headerValue('origin'),dashboard);
  stage='headers';
  assert.equal(await post.headerValue('content-type'),'application/x-www-form-urlencoded');
  assert.equal(await post.headerValue('cookie'),null);
  stage='form';
  const fields=new URLSearchParams(post.postData());
  assert.deepEqual([...fields.keys()],['token']);
  assert.ok(fields.get('token')===ticket);
  stage='response';
  assert.equal((await post.response())?.status(),200);

  stage='preview';
  await popup.waitForURL(preview+'/');
  assert.equal(await popup.title(),'Preview fixture');
  assert.ok(await popup.evaluate(()=>window.opener===null && document.cookie===''));
  assert.equal(page.url(),dashboard+'/');
  stage='cookies';
  const [session]=await context.cookies(preview);
  assert.equal(session.name,'__Host-shapebox-preview');
  assert.ok(session.secure && session.httpOnly && session.sameSite==='Strict');
  assert.equal(session.domain,selected);
  assert.equal(session.path,'/');
  assert.ok(session.value && session.value!==token && session.value!==fields.get('token'));
  assert.deepEqual((await context.cookies(preview)).map(c=>c.name),[session.name]);
  assert.deepEqual((await context.cookies(dashboard)).map(c=>c.name),['__Host-shapebox']);
  stage='ticket cleanup';
  await page.waitForFunction(ui=>ui.ticket===null && !el('preview-ticket').value &&
    !el('preview-open-form').hasAttribute('action') && el('preview-open').disabled,panel);
  stage='dismiss';
  await page.locator('#preview-dismiss').click();
  await page.locator('#preview-panel').waitFor({state:'hidden'});
  await panel.dispose();
  if (!host) {
    stage='withdrawal';
    const refused=await popup.goto(preview+'/after-withdrawal');
    assert.equal(refused.status(),409);
    assert.equal(await refused.headerValue('cache-control'),'no-store');
    assert.equal(await refused.headerValue('set-cookie'),null);
    assert.equal(await refused.headerValue('location'),null);
    assert.equal(refused.request().redirectedFrom(),null);
  }
  passed=true;
} catch {
  process.exitCode=1;
} finally {
  const version=browser?.version() ?? '';
  try { await browser?.close(); } catch { passed=false; process.exitCode=1; }
  console.log(JSON.stringify({passed,stage,version,requestKey:passed?requestKey:undefined}));
}
