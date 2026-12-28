// Exercise shipped modules and real browser inputs. All HTTP and file-stream
// traffic terminates in this fixture, including the lost admission response.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {fileURLToPath} from 'node:url';
import {loadBrowser} from './snapshot_recovery_browser.mjs';

const modulePath = process.env.SHAPEBOX_PLAYWRIGHT_MODULE;
const asset = name => fileURLToPath(new URL('../../internal/httpapi/' + name, import.meta.url));
const sha = data => createHash('sha256').update(data).digest('hex');
const origin = 'https://dashboard.test';
const project = '1'.repeat(32), machine = '2'.repeat(32), transfer = '3'.repeat(32);
const base = '/v1/projects/' + project + '/machines/' + machine;
const actions = base + '/android/actions', uploads = base + '/file-transfers';
const path = uploads + '/' + transfer;
const binding = epoch => ({
  version:2, guest_boot_id:'01234567-89ab-cdef-0123-456789abcdef', agent_epoch:'a'.repeat(32),
  profile_sha256:'b'.repeat(64), container_id:'c'.repeat(64), container_epoch:epoch.repeat(64)
});

test('Android preserves literal text, rejects stale results and retries the original APK once',
  {skip:!modulePath, timeout:60000}, async t => {
  const {chromium} = await loadBrowser(modulePath);
  const browser = await chromium.launch();
  t.after(() => browser.close());
  const page = await browser.newPage({serviceWorkers:'block'});
  page.setDefaultTimeout(5000);
  const errors = [], admissions = [], operations = [], events = [];
  let record, descriptions = 0, installChecks = 0, textChecks = 0;
  page.on('pageerror', e => errors.push(e.message));
  await page.route('**/*', async route => {
    const req = route.request(), url = new URL(req.url());
    const key = req.method() + ' ' + url.pathname;
    const json = data => route.fulfill({json:data});
    if (url.origin === origin && !url.search) {
      if (key === 'GET /') return route.fulfill({contentType:'text/html', body:
        '<!doctype html><main></main><script type="module" src="/android-ui.js"></script>'});
      if (key === 'GET /android-ui.js' || key === 'GET /file-stream-controller.js') {
        return route.fulfill({contentType:'text/javascript',
          path:asset(key === 'GET /android-ui.js' ? 'android_ui.js' : 'file_stream_controller.js')});
      }
      if (key === 'POST ' + actions) {
        const input = req.postDataJSON();
        operations.push(input);
        events.push(input.action);
        return json({operation:{id:operations.length.toString(16).padStart(32,'0')}});
      }
      if (req.method() === 'GET' && url.pathname.startsWith(actions + '/')) {
        const operation_id = url.pathname.slice(actions.length + 1);
        const {action} = operations[parseInt(operation_id,16)-1];
        const result = {operation_id, action, device_id:machine, version:1};
        if (action === 'describe' && ++descriptions === 1) {
          result.display = {orientation:'portrait', width:720, height:1280, epoch:'e'.repeat(32), ready:true};
        }
        result.binding = binding(descriptions === 1 ? 'a' : 'b');
        if (action === 'text' && ++textChecks === 1) result.binding = binding('b');
        if (action === 'list') result.packages = ['org.example.old'];
        if (action === 'install') {
          if (++installChecks === 1) return json({status:'pending'});
          result.package = 'org.example.new';
          result.installed_sha256 = record.descriptor.content_sha256;
        }
        return json({status:'completed',result:{exit_code:0,stdout:Buffer.from(JSON.stringify(result)).toString('base64')}});
      }
      if (key === 'POST ' + uploads) {
        admissions.push(req.postDataJSON());
        events.push('admit');
        if (admissions.length === 1) return route.abort('connectionreset');
        return json({transfer:{id:transfer}});
      }
      if (key === 'GET ' + path) return json({id:transfer,phase:'ready'});
      if (key === 'POST ' + path + '/prepare') {
        const {size,content_sha256,name,action,max_bytes} = admissions[0];
        const command = {version:2,transfer_id:transfer,size,content_sha256,name,action,max_bytes};
        // The receipt hashes descriptor fields in wire order.
        const descriptor = {version:2,transfer_id:transfer,command_sha256:sha(JSON.stringify(command)),size,content_sha256};
        record = {id:transfer, phase:'allocated', command, descriptor};
        return json(record);
      }
      if (key === 'POST ' + path + '/tickets') return json({ticket:'synthetic'});
      if (key === 'POST ' + path + '/commit') {
        events.push('commit');
        return json({...record,phase:'committed',receipt:{version:2,transfer_id:transfer,state:'committed',
          command_sha256:record.descriptor.command_sha256,descriptor_sha256:sha(JSON.stringify(record.descriptor)),
          completed_at:'2026-12-15T00:00:00Z'}});
      }
    }
    errors.push(req.method() + ' ' + req.url());
    return route.abort();
  });
  await page.goto(origin);
  await page.evaluate(({project,machine}) => {
    const frames = window.framesSent = [], changes = window.displayChanges = [];
    let prepared;
    window.WebSocket = class {
      constructor(url,protocol) { this.protocol = protocol; queueMicrotask(() => this.onopen()); }
      close() {}
      send(data) {
        if (typeof data === 'string') return;
        frames.push([...data]);
        if (data.length !== 12 || new DataView(data.buffer,data.byteOffset,12).getUint32(8)) return;
        const {command,descriptor} = prepared;
        const body = new TextEncoder().encode(JSON.stringify({state:'prepared',command,descriptor}));
        const packet = new Uint8Array(body.length+4);
        new DataView(packet.buffer).setUint32(0,body.length);
        packet.set(body,4);
        queueMicrotask(() => this.onmessage({data:packet.buffer}));
      }
    };
    new window.AgentsAndroidUI({
      root:document.querySelector('main'),project,machine,onDisplayChange:d=>changes.push(d.ready),
      api:async (path,method,body) => {
        const reply = await fetch(path,{method,body:JSON.stringify(body),headers:{'Content-Type':'application/json'}});
        const data = await reply.json();
        if (path.endsWith('/prepare')) prepared = data;
        return data;
      }
    });
  }, {project,machine});

  const button = name => page.getByRole('button',{name,exact:typeof name === 'string'});
  const status = text => page.getByRole('status').filter({hasText:text}).waitFor();
  const file = page.locator('input[type=file]'), text = page.getByRole('textbox');
  const apk = {name:'fixture.apk', mimeType:'application/vnd.android.package-archive', buffer:Buffer.from('test APK bytes')};
  const upload = button('Upload and install APK'), retry = button('Retry same APK upload and install');
  const check = button('Check same operation');
  await button('Connect').click();
  await button('Refresh packages').click();
  await status('list completed');
  assert.equal(await page.getByRole('combobox').inputValue(),'org.example.old');
  const send = button('Send text to focused Android field');
  const assertPrivateStatus = async () => assert.doesNotMatch(await page.getByRole('status').innerText(),/Literal/);
  const prefix = '\uFEFFLiteral %s 100% 中文 😀\n';
  const literal = prefix + 'a'.repeat(4096 - Buffer.byteLength(prefix));
  await text.fill(literal + 'x');
  await send.click();
  await status('UTF-8 bytes without NUL');
  await assertPrivateStatus();
  assert.equal(await text.inputValue(),literal + 'x');
  assert.deepEqual(events,['describe','list']);

  await text.fill(literal);
  await send.click();
  await status('Text runtime binding mismatch');
  await assertPrivateStatus();
  assert.equal(await text.inputValue(),'');
  assert.equal(await send.isDisabled(),true);
  assert.equal(operations.at(-1).text,literal);
  assert.equal(operations.at(-1).display_epoch,'e'.repeat(32));
  assert.deepEqual(operations.at(-1).binding,binding('a'));
  await check.click();
  await status('application delivery is not confirmed by this receipt');
  assert.equal(textChecks,2);
  await assertPrivateStatus();
  assert.equal(await check.isDisabled(),true);

  await file.setInputFiles(apk);
  await text.fill('draft');
  await button('Connect').click();
  await status('Connected without a display');
  assert.deepEqual(await page.evaluate(() => displayChanges),[true,false]);
  assert.equal(await page.locator('option').count(),0);
  assert.equal(await text.inputValue(),'');
  assert.equal(await file.inputValue(),'');
  for (const name of [/^Uninstall/, /^Launch/, /^Send text/, /portrait/, /landscape/]) {
    assert.equal(await button(name).isDisabled(),true);
  }

  await file.setInputFiles(apk);
  await file.evaluate(input => {
    input.files[0].slice = () => { throw new DOMException('File unavailable','NotReadableError'); };
  });
  await upload.click();
  await status('select a readable APK');
  assert.equal(await retry.isDisabled(),true);
  assert.equal(await check.isDisabled(),true);
  await button('Cancel APK upload and skip install').click();
  await status('APK upload: canceled');
  assert.equal(admissions.length,0);

  await file.setInputFiles(apk);
  await upload.click();
  await status('Retry the same APK upload');
  assert.equal(admissions.length,1);
  assert.equal(admissions[0].content_sha256,sha(apk.buffer));
  assert.ok(admissions[0].key);
  for (const control of [file,upload,check,button('Connect')]) assert.equal(await control.isDisabled(),true);
  await retry.click();
  await status('Android install: pending');
  assert.deepEqual(admissions,[admissions[0],admissions[0]]);
  assert.deepEqual(await page.evaluate(() => framesSent[1]),[...apk.buffer]);
  assert.equal(await retry.isDisabled(),true);
  await check.click();
  await status('Installed APK SHA-256: ' + sha(apk.buffer));
  assert.deepEqual(events,['describe','list','text','describe','admit','admit','commit','install']);
  assert.equal(installChecks,2);
  assert.equal(operations.at(-1).transfer_id,transfer);
  assert.deepEqual(operations.at(-1).binding,binding('b'));
  assert.equal(await check.isDisabled(),true);
  assert.deepEqual(errors,[]);
});
