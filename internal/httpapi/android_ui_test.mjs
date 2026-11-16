import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
const source=(await readFile(new URL("./android_ui.js",import.meta.url),"utf8")).replace('import { FileStreamController } from "/file-stream-controller.js";','');
const {AndroidUI}=await import('data:text/javascript;base64,'+Buffer.from(source).toString('base64'));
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

test('literal Unicode and percent text is submitted unchanged and field cleared',async()=>{
 const ui=fixture({});const value='literal %s 中文 😀\nnext';ui.text={value};ui.binding={version:2};ui.display={ready:true,epoch:'e'.repeat(32)};ui.pending=null;let call;ui.submit=async(action,extra)=>{call={action,extra}};await ui.submitText();assert.deepEqual(call,{action:'text',extra:{text:value,display_epoch:'e'.repeat(32)}});assert.equal(ui.text.value,'');
});
test('text rejects NUL malformed Unicode and oversized UTF8 before admission',async()=>{
 for(const value of ['','\0','\ud800','😀'.repeat(1025)]){const ui=fixture({});ui.text={value};ui.binding={version:2};ui.pending=null;ui.submit=async()=>assert.fail('invalid text admitted');await assert.rejects(ui.submitText(),/UTF-8/);assert.equal(ui.text.value,value)}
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
