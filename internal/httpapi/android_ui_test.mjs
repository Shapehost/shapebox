import test from "node:test";
import { createHash } from "node:crypto";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
const controller = 'data:text/javascript;base64,' + (await readFile(new URL('./file_stream_controller.js', import.meta.url))).toString('base64');
const source=(await readFile(new URL("./android_ui.js",import.meta.url),"utf8")).replace('/file-stream-controller.js', controller);
const {AndroidUI,androidLimitationLines,androidForkDisclosureText,androidInstallRefusalText}=await import('data:text/javascript;base64,'+Buffer.from(source).toString('base64'));
function fixture(result){const ui=Object.create(AndroidUI.prototype);Object.assign(ui,{dead:false,machine:'a'.repeat(32),pending:{key:'same-key',action:'install'},base:'/actions',status:{},api:async(path,method,body)=>{ui.calls.push({path,method,body});return path==='/actions'?{operation:{id:'b'.repeat(32)}}:result},calls:[]});return ui;}
test('unknown result retains operation identity and never readmits',async()=>{const ui=fixture({status:'unknown'});await ui.recover();await ui.recover();assert.equal(ui.calls.filter(c=>c.method==='POST').length,1);assert.equal(ui.pending.key,'same-key');assert.match(ui.status.textContent,/unresolved/)});
test('successful install binds exact result and reports digest',async()=>{const r={operation_id:'b'.repeat(32),device_id:'a'.repeat(32),action:'install',package:'com.example.app',installed_sha256:'c'.repeat(64)};const ui=fixture({status:'completed',result:{exit_code:0,stdout:Buffer.from(JSON.stringify(r)).toString('base64')}});await ui.recover();assert.equal(ui.pending,null);assert.match(ui.status.textContent,/Installed APK SHA-256/)});
test('foreign operation result does not clear pending identity',async()=>{const ui=fixture({status:'completed',result:{exit_code:0,stdout:Buffer.from(JSON.stringify({operation_id:'c'.repeat(32)})).toString('base64')}});await assert.rejects(ui.recover(),/identity mismatch/);assert.equal(ui.pending.key,'same-key')});

test('logcat displays plain text only for exact operation and binding',async()=>{
 const binding={version:2,container_epoch:'e'.repeat(64)};
 const decoded={operation_id:'b'.repeat(32),device_id:'a'.repeat(32),action:'logcat',binding,log:'<script>doNotExecute()</script>',log_truncated:true};
 const ui=fixture({status:'completed',result:{exit_code:0,stdout:Buffer.from(JSON.stringify(decoded)).toString('base64')}});ui.pending={action:'logcat',binding};ui.logs={};await ui.recover();assert.match(ui.logs.textContent,/Tail limited/);assert.match(ui.logs.textContent,/<script>/);assert.equal(ui.logs.innerHTML,undefined);
});
test('logcat rejects stale container binding and oversized output',async()=>{
 for(const bad of [{binding:{container_epoch:'old'},log:'secret'},{binding:{container_epoch:'current'},log:'x'.repeat(1025)}]){
 const decoded={operation_id:'b'.repeat(32),device_id:'a'.repeat(32),action:'logcat',...bad};const ui=fixture({status:'completed',result:{exit_code:0,stdout:Buffer.from(JSON.stringify(decoded)).toString('base64')}});ui.pending={action:'logcat',binding:{container_epoch:'current'}};ui.logs={textContent:''};await assert.rejects(ui.recover(),/binding or size/);assert.equal(ui.logs.textContent,'');
 }
});
test('disposed panel ignores late logcat completion',async()=>{
 const ui=fixture({status:'completed',result:{exit_code:0,stdout:''}});ui.dead=true;ui.operationID='b'.repeat(32);ui.request=async()=>({status:'completed'});ui.logs={textContent:''};await ui.recover();assert.equal(ui.logs.textContent,'');
});

test('uninstall clears only the verified selected package',async()=>{
 const binding={version:2,container_epoch:'current'};const decoded={operation_id:'b'.repeat(32),device_id:'a'.repeat(32),action:'uninstall',binding,package:'org.example.app'};
 const ui=fixture({status:'completed',result:{exit_code:0,stdout:Buffer.from(JSON.stringify(decoded)).toString('base64')}});ui.pending={action:'uninstall',binding,package:decoded.package};const removed=[];ui.packages={options:[{value:decoded.package,remove(){removed.push(this.value)}},{value:'org.other.app',remove(){removed.push(this.value)}}]};await ui.recover();assert.deepEqual(removed,[decoded.package]);assert.equal(ui.pending,null);
});
test('uninstall unknown outcome preserves original operation without retry',async()=>{
 const ui=fixture({status:'unknown'});ui.pending={key:'original',action:'uninstall',package:'org.example.app'};await ui.recover();await ui.recover();assert.equal(ui.calls.filter(c=>c.method==='POST').length,1);assert.equal(ui.pending.key,'original');
});
test('foreign uninstall package cannot remove UI selection',async()=>{
 const ui=fixture({status:'completed',result:{exit_code:0,stdout:Buffer.from(JSON.stringify({operation_id:'b'.repeat(32),device_id:'a'.repeat(32),action:'uninstall',package:'org.other.app',binding:{}})).toString('base64')}});ui.pending={action:'uninstall',package:'org.example.app',binding:{}};await assert.rejects(ui.recover(),/identity mismatch/);assert.ok(ui.pending);
});

test('literal Unicode, including a leading U+FEFF at the UTF-8 limit, is submitted unchanged', async () => {
  for (const value of ['literal %s 中文 😀\nnext', '\uFEFF', '\uFEFF' + 'a'.repeat(4093)]) {
    const ui = fixture({});
    ui.text = {value};
    ui.binding = {version:2};
    ui.display = {ready:true, epoch:'e'.repeat(32)};
    ui.pending = null;
    let call;
    ui.submit = async (action, extra) => { call = {action, extra}; };
    await ui.submitText();
    assert.deepEqual(call, {action:'text', extra:{text:value, display_epoch:ui.display.epoch}});
    assert.equal(ui.text.value, '');
  }
});
test('text rejects NUL malformed Unicode and oversized UTF8 before admission',async()=>{
 for(const value of ['','\0','\ud800','😀'.repeat(1025),'\uFEFF'+'a'.repeat(4094)]){const ui=fixture({});ui.text={value};ui.binding={version:2};ui.pending=null;ui.submit=async()=>assert.fail('invalid text admitted');await assert.rejects(ui.submitText(),/UTF-8/);assert.equal(ui.text.value,value)}
});
test('unknown text operation is never replaced or echoed in status',async()=>{
 const ui=fixture({status:'unknown'});ui.pending={key:'original-text',action:'text',text:'private payload'};await ui.recover();await ui.recover();assert.equal(ui.calls.filter(c=>c.method==='POST').length,1);assert.equal(ui.pending.key,'original-text');assert.ok(!ui.status.textContent.includes('private payload'));
});

test('rotation invalidates viewer before submitting the exact old display epoch',async()=>{
 const ui=fixture({});ui.pending=null;ui.binding={version:2};ui.display={epoch:'e'.repeat(32),orientation:'portrait',ready:true};const order=[];ui.onDisplayChange=async d=>{order.push('invalidate');assert.equal(d.ready,false)};ui.submit=async(action,payload)=>{order.push('submit');assert.equal(action,'orientation');assert.equal(payload.display_epoch,'e'.repeat(32));assert.equal(payload.orientation,'landscape')};await ui.rotate('landscape');assert.deepEqual(order,['invalidate','submit']);
});
test('failed viewer invalidation prevents rotation admission',async()=>{
 const ui=fixture({});ui.pending=null;ui.binding={version:2};ui.display={epoch:'e'.repeat(32)};ui.onDisplayChange=async()=>{throw Error('not closed')};ui.submit=async()=>assert.fail('rotation admitted');await assert.rejects(ui.rotate('landscape'),/not closed/);
});

test('limitations render server statements as text and fail closed when absent',()=>{
 const l={version:1,raw_adb:false,native_abis:['x86_64'],arm_translation:false,google_play_services:false,play_integrity:false,rendering:'software',display_width:720,display_height:1280,statements:['x86_64 native code only','<img src=x onerror=alert(1)>',7,'x'.repeat(513)]};
 assert.deepEqual(androidLimitationLines(l),['x86_64 native code only','<img src=x onerror=alert(1)>']);
 for(const bad of [undefined,null,{},{version:2,statements:['a'],raw_adb:false},{version:1,statements:['a'],raw_adb:true},{version:1,statements:[],raw_adb:false}])assert.match(androidLimitationLines(bad)[0],/unqualified/);
});
test('fork disclosure states copied identifiers and fails closed when absent',()=>{
 const d={version:1,copied:['android_device_identifiers','app_credentials_and_tokens'],reset:['os_machine_id'],summary:'Copies app data, Android IDs and app credentials; only platform identity is reset.'};
 assert.equal(androidForkDisclosureText(d),d.summary);
 for(const bad of [undefined,{},{...d,version:2},{...d,summary:''},{...d,copied:undefined}])assert.match(androidForkDisclosureText(bad),/copies all app data, Android identifiers and app credentials/);
});
test('panel shows limitations and fork disclosure before any action',async()=>{
 const nodes=[];const node=tag=>{const n={tag,children:[],attrs:{},textContent:'',append(...c){this.children.push(...c)},replaceChildren(){this.children=[]},setAttribute(k,v){this.attrs[k]=v}};nodes.push(n);return n;};
 const saved=globalThis.document;globalThis.document={createElement:node};
 const src=(await readFile(new URL("./android_ui.js",import.meta.url),"utf8")).replace('import { FileStreamController } from "/file-stream-controller.js";','class FileStreamController{constructor(){this.active=false}reset(){}}');
 const mod=await import('data:text/javascript;base64,'+Buffer.from(src).toString('base64'));
 try{
  const root=node('section');
  const limitations={version:1,raw_adb:false,statements:['No Google Play services','Software rendering only']};
  const forkDisclosure={version:1,copied:['app_credentials_and_tokens'],reset:['hostname'],summary:'Android IDs and app credentials are copied; only platform identity is reset.'};
  new mod.AndroidUI({root,api:async()=>assert.fail('no request before connect'),project:'p',machine:'a'.repeat(32),limitations,forkDisclosure});
  const list=root.children.find(n=>n.tag==='ul'&&n.attrs['aria-label']==='Android template limitations');
  assert.deepEqual(list.children.map(n=>n.textContent),limitations.statements);
  assert.ok(root.children.some(n=>n.tag==='p'&&n.textContent==='Snapshot and fork: '+forkDisclosure.summary));
  assert.ok(nodes.every(n=>n.innerHTML===undefined));
 }finally{globalThis.document=saved;}
});

const refusalDecoded={operation_id:'b'.repeat(32),device_id:'a'.repeat(32),action:'install',package:'org.example.arm',refusal:'apk_native_abi_unsupported',apk_native_abis:['arm64-v8a','armeabi-v7a']};
const refusalRecord=()=>({status:'completed',android_refusal:{code:'apk_native_abi_unsupported',package:'org.example.arm',apk_native_abis:['arm64-v8a','armeabi-v7a'],supported_abis:['x86_64'],installed:false,message:'APK refused before install: its native libraries are built only for arm64-v8a, armeabi-v7a. Nothing was installed.'},result:{exit_code:0,stdout:Buffer.from(JSON.stringify(refusalDecoded)).toString('base64')}});
test('ARM-only install shows the typed refusal and never claims an install',async()=>{
 const ui=fixture(refusalRecord());await ui.recover();
 assert.equal(ui.pending,null);assert.equal(ui.operationID,null);
 assert.match(ui.status.textContent,/^Install refused \(apk_native_abi_unsupported\): APK refused before install/);
 assert.doesNotMatch(ui.status.textContent,/completed|Installed APK SHA-256|Verified installed/);
 assert.equal(ui.calls.filter(c=>c.method==='POST').length,1);
});
test('install refusal must agree with the typed guest result',async()=>{
 const cases=[
  r=>{delete r.android_refusal},
  r=>{r.android_refusal.code='apk_refused'},
  r=>{r.android_refusal.installed=true},
  r=>{r.android_refusal.package='org.other.app'},
  r=>{r.android_refusal.apk_native_abis=['arm64-v8a']},
  r=>{r.android_refusal.apk_native_abis=[]},
  r=>{r.android_refusal.message=''},
  r=>{r.android_refusal.message='x'.repeat(1025)},
  r=>{r.result.stdout=Buffer.from(JSON.stringify({...refusalDecoded,installed_sha256:'c'.repeat(64)})).toString('base64')},
  r=>{r.result.stdout=Buffer.from(JSON.stringify({...refusalDecoded,refusal:undefined})).toString('base64')},
 ];
 for(const change of cases){const r=refusalRecord();change(r);const ui=fixture(r);await assert.rejects(ui.recover(),/refusal mismatch/);assert.equal(ui.pending.key,'same-key')}
});
test('refusal text helper ignores ordinary results only',()=>{
 assert.equal(androidInstallRefusalText({status:'completed'},{action:'install',installed_sha256:'c'.repeat(64)}),null);
 assert.throws(()=>androidInstallRefusalText({android_refusal:{code:'apk_native_abi_unsupported'}},{action:'install'}),/refusal mismatch/);
});

function connectedPanel(t, api, onDisplayChange) {
  const saved = globalThis.document;
  const node = () => ({
    value: "", setAttribute() {}, append() {}, replaceChildren() { this.value = ""; }
  });
  globalThis.document = {createElement: node};
  t.after(() => {globalThis.document = saved;});
  const ui = new AndroidUI({root:node(), project:"f".repeat(32), machine:"a".repeat(32), startOperationID:"c".repeat(32), api, onDisplayChange});
  ui.binding = {version:2, container_epoch:"a".repeat(64)};
  ui.file.files = [new Blob(["APK"])];
  ui.render();
  return ui;
}

test("unreadable APK can be canceled locally and reselected", async t => {
  const ui = connectedPanel(t, async () => assert.fail("unexpected admission"));
  ui.file.files = [{size:1, slice(){ throw Error("unreadable"); }}];
  await ui.install.onclick();
  assert.match(ui.status.textContent, /readable APK/);
  assert.equal(ui.retryUpload.disabled, true);
  assert.equal(ui.check.disabled, true);
  assert.equal(ui.cancelUpload.disabled, false);
  await ui.cancelUpload.onclick();
  assert.equal(ui.install.disabled, false);
  assert.equal(ui.file.disabled, false);
});

function interruptedUpload(t) {
  const id = "c".repeat(32), admissions = [], installs = [];
  let committed;
  const ui = connectedPanel(t, async (path, method, body) => {
    if (path.endsWith("/file-transfers")) {
      admissions.push(structuredClone(body));
      if (admissions.length === 1) throw Error("lost admission");
      const descriptor = {version:2, transfer_id:id, command_sha256:"d".repeat(64),
        size:body.size, content_sha256:body.content_sha256};
      committed = {id, phase:"committed", descriptor, command:{...body, transfer_id:id},
        receipt:{version:2, transfer_id:id, command_sha256:descriptor.command_sha256,
          descriptor_sha256:createHash("sha256").update(JSON.stringify(descriptor)).digest("hex"),
          state:"committed", completed_at:"2026-11-14T00:00:00Z"}};
      return {transfer:{id}};
    }
    if (path.endsWith("/release")) throw Error("lost cancellation");
    if (path.endsWith("/"+id)) return committed;
    if (path.endsWith("/actions")) {
      installs.push(body);
      return {operation:{id:"b".repeat(32)}};
    }
    if (path.endsWith("/"+"b".repeat(32))) return {status:"pending"};
    throw Error("unexpected request");
  });
  return {ui, admissions, installs, id};
}

test("explicit APK retry preserves admission and installs confirmed transfer once", async t => {
  const {ui, admissions, installs, id} = interruptedUpload(t);
  await ui.install.onclick();
  assert.equal(admissions.length,1);
  assert.equal(ui.check.disabled,true);
  assert.equal(ui.retryUpload.disabled,false);
  assert.equal(ui.connect.disabled,true);
  assert.equal(ui.list.disabled,true);
  assert.equal(ui.install.disabled,true);
  ui.file.files = [new Blob(["replacement"])];
  await ui.retryUpload.onclick();
  assert.deepEqual(admissions,[admissions[0],admissions[0]]);
  assert.equal(ui.check.disabled,false);
  await ui.check.onclick();
  assert.equal(installs.length,1);
  assert.equal(installs[0].transfer_id,id);
  assert.deepEqual(installs[0].binding,ui.binding);
  assert.equal(ui.pending.key,installs[0].key);
});

test("checking an ambiguous cancellation never installs a committed APK", async t => {
  const {ui, admissions, installs} = interruptedUpload(t);
  await ui.install.onclick();
  await ui.cancelUpload.onclick();
  assert.deepEqual(admissions,[admissions[0],admissions[0]]);
  assert.equal(ui.retryUpload.disabled,true);
  assert.equal(ui.check.disabled,false);
  await ui.check.onclick();
  assert.equal(installs.length,0);
  assert.match(ui.status.textContent,/Installation skipped/);
  assert.equal(ui.install.disabled,false);
});

test("reconnect clears old runtime selections and invalidates a missing display before enabling actions", async t => {
  const changes = [], binding = runtimeBinding("b");
  const operation_id = "b".repeat(32);
  const stdout = Buffer.from(JSON.stringify({version:1, operation_id, action:"describe", device_id:"a".repeat(32), binding})).toString("base64");
  const ui = connectedPanel(t, async (path, method) => method === "POST"
    ? {operation:{id:operation_id}} : {status:"completed",result:{exit_code:0,stdout}},
    async d => {changes.push(d); if (changes.length===1) throw Error("viewer busy");});
  ui.display = {orientation:"portrait",epoch:"e".repeat(32),ready:true};
  ui.packages.value = "old.package";
  ui.text.value = "old draft";
  ui.file.value = "old.apk";
  await ui.connect.onclick();
  assert.notDeepEqual(ui.binding,binding);
  assert.equal(ui.check.disabled,false);
  assert.equal(ui.uninstall.disabled,true);
  await ui.check.onclick();
  assert.deepEqual(changes.map(d=>d.ready),[false,false]);
  assert.deepEqual(ui.binding,binding);
  assert.equal(ui.display,null);
  assert.equal(ui.packages.value,"");
  assert.equal(ui.text.value,"");
  assert.equal(ui.file.value,"");
  assert.equal(ui.list.disabled,false);
  for (const b of [ui.uninstall,ui.launch,ui.sendText,ui.landscape,ui.portrait]) assert.equal(b.disabled,true);
});

test("first describe without a display invalidates an independent desktop before connecting", async t => {
  const operation_id = "b".repeat(32), binding = runtimeBinding("c");
  const stdout = Buffer.from(JSON.stringify({version:1, operation_id, action:"describe", device_id:"a".repeat(32), binding})).toString("base64");
  const changes = [];
  const ui = connectedPanel(t, async (path, method) => method === "POST"
    ? {operation:{id:operation_id}} : {status:"completed",result:{exit_code:0,stdout}},
    async d => {changes.push(d); if (changes.length === 1) throw Error("viewer busy");});
  ui.binding = null;
  ui.render();
  await ui.connect.onclick();
  assert.equal(ui.binding,null);
  assert.equal(ui.install.disabled,true);
  assert.equal(ui.operationID,operation_id);
  await ui.check.onclick();
  assert.deepEqual(changes,[{ready:false},{ready:false}]);
  assert.deepEqual(ui.binding,binding);
  assert.equal(ui.sendText.disabled,true);
});

function runtimeBinding(epoch) {
  return {version:2, guest_boot_id:"01234567-89ab-cdef-0123-456789abcdef", agent_epoch:"a".repeat(32),
    profile_sha256:"b".repeat(64), container_id:"c".repeat(64), container_epoch:epoch.repeat(64)};
}

test("describe requires a valid runtime and display identity before enabling controls", async t => {
  const operation_id = "b".repeat(32), changes = [], display = {
    orientation:"portrait", epoch:"e".repeat(32), width:720, height:1280, ready:true
  };
  const valid = {version:1, operation_id, action:"describe", device_id:"a".repeat(32), binding:runtimeBinding("d"), display};
  let reply, posts = 0;
  const ui = connectedPanel(t, async (path, method) => {
    if (method === "POST") { posts++; return {operation:{id:operation_id}}; }
    return {status:"completed",result:{exit_code:0,stdout:Buffer.from(JSON.stringify(reply)).toString("base64")}};
  }, d => changes.push(d));
  ui.binding = null;
  ui.render();
  const bad = [{version:2}, {binding:{}}, {display:false}, {display:{...display,epoch:[display.epoch]}}];
  for (const [k,v] of Object.entries(valid.binding)) {
    bad.push({binding:{...valid.binding,[k]:[v]}}, {binding:{...valid.binding,[k]:typeof v === "string" ? v.slice(1) : 1}});
  }
  for (const patch of bad) {
    reply = {...valid,...patch};
    await (posts ? ui.check : ui.connect).onclick();
    assert.equal(ui.binding,null);
    assert.equal(ui.operationID,operation_id);
    assert.equal(ui.check.disabled,false);
    assert.equal(ui.install.disabled,true);
    assert.equal(ui.sendText.disabled,true);
    assert.deepEqual(changes,[]);
  }
  reply = {...valid,display:{...display,ready:false}};
  await ui.check.onclick();
  assert.equal(posts,1);
  assert.match(ui.status.textContent,/display is not ready/i);
  assert.equal(ui.sendText.disabled,true);
  assert.equal(ui.portrait.disabled,false); // Explicit rotation can recover a pending epoch.
  assert.equal(ui.list.disabled,false);
  assert.deepEqual(changes,[reply.display]);
});

test("rotation recovers a pending display only after a fresh ready epoch", async t => {
  const binding = runtimeBinding("d"), changes = [], posts = [];
  const pending = {orientation:"portrait", epoch:"e".repeat(32), width:720, height:1280, ready:false};
  const ready = {orientation:"landscape", epoch:"f".repeat(32), width:1280, height:720, ready:true};
  const describeID = "b".repeat(32), rotateID = "c".repeat(32);
  let rotated = null;
  const ui = connectedPanel(t, async (path, method, body) => {
    if (method === "POST") {
      posts.push(body);
      return {operation:{id:body.action === "describe" ? describeID : rotateID}};
    }
    const describing = path.endsWith("/" + describeID);
    if (!describing && !rotated) return {status:"pending"};
    const result = {version:1, device_id:"a".repeat(32), binding,
      operation_id:describing ? describeID : rotateID, action:describing ? "describe" : "orientation",
      display:describing ? pending : rotated};
    return {status:"completed", result:{exit_code:0, stdout:Buffer.from(JSON.stringify(result)).toString("base64")}};
  }, d => changes.push(d));
  await ui.connect.onclick();
  assert.equal(ui.sendText.disabled,true);
  assert.equal(ui.landscape.disabled,false);
  await ui.landscape.onclick();
  assert.deepEqual(posts.map(p => p.action),["describe","orientation"]);
  assert.deepEqual(posts[1].binding,binding);
  assert.equal(posts[1].display_epoch,pending.epoch);
  assert.equal(posts[1].orientation,"landscape");
  assert.equal(ui.operationID,rotateID);
  assert.equal(ui.sendText.disabled,true);
  assert.deepEqual(changes,[pending,{...pending,orientation:"landscape"}]);

  rotated = {...ready,epoch:pending.epoch};
  await ui.check.onclick();
  assert.match(ui.status.textContent,/rotation result mismatch/i);
  assert.equal(ui.sendText.disabled,true);
  assert.equal(changes.length,2);

  rotated = ready;
  await ui.check.onclick();
  assert.equal(posts.length,2);
  assert.equal(ui.pending,null);
  assert.deepEqual(changes[2],ready);
  assert.deepEqual(ui.display,ready);
  assert.equal(ui.sendText.disabled,false);
});

function refusedInput() {
  const operation = {id:"b".repeat(32), machine_id:"a".repeat(32), project_id:"f".repeat(32),
    start_operation_id:"c".repeat(32), command_sha256:"d".repeat(64), status:"pending",
    issued_at:"2026-12-30T00:00:00Z", expires_at:"2026-12-30T00:05:00Z", private_until:"2026-12-30T00:20:00Z"};
  const result = {version:1, exec_id:operation.id, command_sha256:operation.command_sha256,
    status:"completed", exit_code:1, timed_out:false, canceled:false, truncated:false,
    started_at:"2026-12-30T00:00:01Z", completed_at:"2026-12-30T00:00:02Z"};
  return {operation, record:{...operation, status:"completed", result}};
}

function displayPanel(t, api, onChange) {
  const ui = connectedPanel(t, api, onChange);
  ui.binding = runtimeBinding("d");
  ui.display = {orientation:"portrait", epoch:"e".repeat(32), width:720, height:1280, ready:true};
  ui.render();
  return ui;
}

test("no editor releases only the admitted text action without echo, delivery credit or resubmission", async t => {
  const {operation, record} = refusedInput(), posts = [], reads = [];
  const ui = displayPanel(t, async (path, method, body) => {
    if (method === "POST") { posts.push(body); return {operation, replayed:false}; }
    reads.push(path);
    return reads.length === 1 ? operation : record;
  });
  ui.text.value = "private input";
  await ui.sendText.onclick();
  assert.equal(ui.text.value, "");
  assert.equal(ui.connect.disabled, true);
  assert.equal(ui.check.disabled, false);
  await ui.check.onclick();
  assert.deepEqual(reads, [ui.base + "/" + operation.id, ui.base + "/" + operation.id]);
  assert.equal(posts.length, 1);
  assert.equal(posts[0].action, "text");
  assert.equal(posts[0].display_epoch, ui.display.epoch);
  assert.match(ui.status.textContent, /refused.*no editor/i);
  assert.doesNotMatch(ui.status.textContent, /private input|completed|delivered|unresolved/i);
  assert.equal(ui.pending, null);
  assert.equal(ui.operationID, null);
  assert.equal(ui.check.disabled, true);
  for (const b of [ui.connect,ui.sendText,ui.landscape]) assert.equal(b.disabled, false);
});

test("stale epoch on replayed rotation clears the display until explicit reconnect", async t => {
  const {record} = refusedInput(), posts = [], changes = [];
  const fresh = {orientation:"portrait", epoch:"f".repeat(32), width:720, height:1280, ready:true};
  const id = "1".repeat(32);
  const ui = displayPanel(t, async (path, method, body) => {
    if (method === "POST") {
      posts.push(body.action);
      return body.action === "orientation" ? {operation:record, replayed:true} : {operation:{id}};
    }
    if (path.endsWith("/" + record.id)) return record;
    const decoded = {version:1, operation_id:id, device_id:record.machine_id, action:"describe", binding:ui.binding, display:fresh};
    return {status:"completed", result:{exit_code:0, stdout:Buffer.from(JSON.stringify(decoded)).toString("base64")}};
  }, d => changes.push(d));
  await ui.landscape.onclick();
  assert.deepEqual(posts, ["orientation"]);
  assert.match(ui.status.textContent, /rotation refused.*connect/i);
  assert.equal(ui.display, null);
  assert.equal(ui.pending, null);
  assert.equal(ui.operationID, null);
  assert.equal(ui.connect.disabled, false);
  assert.equal(changes.at(-1).ready, false);
  for (const b of [ui.sendText,ui.landscape,ui.portrait,ui.check]) assert.equal(b.disabled, true);
  await ui.connect.onclick();
  assert.deepEqual(posts, ["orientation","describe"]);
  assert.deepEqual(ui.display, fresh);
  assert.equal(ui.sendText.disabled, false);
});

test("a transport error cannot masquerade as the local binding warning or echo input", async t => {
  const {operation} = refusedInput();
  let posts = 0;
  const ui = displayPanel(t, async (path, method) => {
    if (method === "POST") { posts++; return {operation}; }
    throw Error("Text runtime binding mismatch: private input");
  });
  ui.text.value = "private input";
  await ui.sendText.onclick();
  await ui.check.onclick();
  assert.equal(posts, 1);
  assert.equal(ui.operationID, operation.id);
  assert.equal(ui.sendText.disabled, true);
  assert.match(ui.status.textContent, /^Text input outcome is unresolved/);
  assert.doesNotMatch(ui.status.textContent, /private input|runtime binding mismatch/i);
});

test("ambiguous or foreign text results stay locked to a single admission", async t => {
  const {operation, record} = refusedInput(), other = "9".repeat(32), digest = other + other;
  let reply = operation, posts = 0, reads = 0;
  const ui = displayPanel(t, async (path, method) => {
    if (method === "POST") { posts++; return {operation, replayed:false}; }
    reads++;
    return reply;
  });
  ui.text.value = "private input";
  await ui.sendText.onclick();
  const original = ui.pending;
  // Even a changed command consistent across the GET and its result is foreign.
  const cases = [
    {id:other, result:{...record.result,exec_id:other}}, {machine_id:other}, {project_id:other}, {start_operation_id:other},
    {command_sha256:digest,result:{...record.result,command_sha256:digest}},
    {status:"unknown", result:undefined}, {status:"expired", result:undefined},
    {status:"private input", result:undefined}, {result:null}, {android_refusal:{code:"apk_native_abi_unsupported"}},
    ...[{exec_id:other}, {status:"unknown"}, {command_sha256:digest}, {version:2}, {exit_code:2}, {exit_code:"1"},
      {timed_out:true}, {truncated:true}, {canceled:true}, {timed_out:undefined}, {truncated:0}, {canceled:null},
      {error_code:"busy"}, {stdout:"eA=="}, {stderr:"eA=="}, {stdout:[]}, {retirement_version:2}]
      .map(change => ({result:{...record.result,...change}}))
  ];
  for (const change of cases) {
    reply = {...record,...change};
    await ui.check.onclick();
    assert.equal(ui.pending, original);
    assert.equal(ui.operationID, operation.id);
    assert.equal(ui.check.disabled, false);
    for (const b of [ui.connect,ui.sendText,ui.landscape]) assert.equal(b.disabled, true);
    assert.doesNotMatch(ui.status.textContent, /private input|refused|delivered/i);
  }
  assert.equal(posts, 1);
  assert.equal(reads, 1 + cases.length);
});

test("a contradictory admission never converts a later bare exit into proof", async t => {
  const {operation, record} = refusedInput();
  for (const [name, admission] of Object.entries({
    unknown:{...operation, status:"unknown"},
    missingStatus:{...operation, status:undefined},
    pendingResult:{...operation, result:record.result},
    pendingRefusal:{...operation, android_refusal:{}},
    differentTerminal:{...record, result:{...record.result, exit_code:0}},
    mismatchedTerminal:{...record, result:{...record.result, exec_id:"0".repeat(32)}},
    expiredTerminal:{...record, result:undefined},
    noRuntime:operation
  })) {
    await t.test(name, async t => {
      let posts = 0;
      const ui = displayPanel(t, async (path, method) => {
        if (method === "POST") { posts++; return {operation:admission}; }
        return record;
      });
      if (name === "noRuntime") ui.startOperationID = undefined;
      ui.text.value = "private input";
      await ui.sendText.onclick();
      await ui.check.onclick();
      assert.equal(posts, 1);
      assert.equal(ui.pending?.action, "text");
      assert.equal(ui.connect.disabled, true);
      assert.equal(ui.sendText.disabled, true);
      assert.doesNotMatch(ui.status.textContent, /private input|refused|delivered/i);
    });
  }
});

test("rotation refusal waits for the viewer to acknowledge invalidation", async t => {
  const {operation, record} = refusedInput();
  let posts = 0, calls = 0;
  const ui = displayPanel(t, async (path, method) => {
    if (method === "POST") { posts++; return {operation}; }
    return record;
  }, display => {
    if (!display.ready && ++calls === 2) throw Error("viewer unavailable");
  });
  await ui.landscape.onclick();
  assert.equal(ui.pending.action, "orientation");
  assert.equal(ui.display, null);
  assert.equal(ui.connect.disabled, true);
  await ui.check.onclick();
  assert.equal(posts, 1);
  assert.equal(calls, 3);
  assert.equal(ui.pending, null);
  assert.equal(ui.connect.disabled, false);
  assert.equal(ui.landscape.disabled, true);
});

test("incomplete or foreign admissions cannot prove a bare rotation refusal", async t => {
  const {operation, record} = refusedInput(), other = "9".repeat(32);
  for (const [name, admission] of Object.entries({
    legacy:{id:operation.id}, project:{...operation, project_id:other}, machine:{...operation, machine_id:other},
    digest:{...operation, command_sha256:""}, start:{...operation, start_operation_id:other}, id:{...operation, id:[operation.id]}
  })) {
    await t.test(name, async t => {
      let posts = 0;
      const ui = displayPanel(t, async (path, method) => {
        if (method === "POST") { posts++; return {operation:admission}; }
        return {...record, ...admission, status:"completed"};
      });
      await ui.landscape.onclick();
      await ui.check.onclick();
      assert.equal(posts, 1);
      assert.equal(ui.pending.action, "orientation");
      assert.equal(ui.check.disabled, false);
      assert.equal(ui.connect.disabled, true);
      assert.doesNotMatch(ui.status.textContent, /refused/i);
    });
  }
});
