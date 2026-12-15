// Drives the adapter's file_browser stage against the shipped dashboard file
// panel: the real internal/httpapi/file_stream_ui.js and file_stream_controller.js
// run unmodified behind a fake transfer API/WebSocket and a minimal fake page.
// This is a source-level harness, not installed guest acceptance.
import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import {readFileSync} from 'node:fs';
import {mkdtemp,writeFile,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createHash,randomBytes} from 'node:crypto';
import {FileStreamController,frame,PUBLISH_REFUSED,REFUSED_BEFORE_OPEN,TRANSFER_CLOSE_MESSAGES} from '../../internal/httpapi/file_stream_controller.js';
import {BrowserAdapter,transferOutcome,fileTransferSignals} from './persistent_workflow_browser.mjs';

const sha=b=>createHash('sha256').update(b).digest('hex');
const uiSource=readFileSync(new URL('../../internal/httpapi/file_stream_ui.js',import.meta.url),'utf8').replace(/^import .*;\n/,'').replace('export class FileStreamUI','class FileStreamUI');
const project='a'.repeat(32),machine='b'.repeat(32);

// Fake control plane and node stream. `fault` injects one failure mode.
function server(stored,fault){
 const records=new Map();let serial=0;const uploads=new Map();
 const receipt=(r,state)=>({version:2,transfer_id:r.id,command_sha256:r.descriptor.command_sha256,descriptor_sha256:sha(Buffer.from(JSON.stringify({version:2,transfer_id:r.id,command_sha256:r.descriptor.command_sha256,size:r.descriptor.size,content_sha256:r.descriptor.content_sha256}))),state,completed_at:'2026-11-18T00:00:00Z'});
 async function api(path,method,body){
  const base=`/v1/projects/${project}/machines/${machine}/file-transfers`;
  if(path===base){const id=(++serial).toString(16).padStart(32,'c');const content=body.action==='get'?stored.get(body.name):null;if(body.action==='get'&&!content)throw Error('missing');records.set(id,{id,input:body,content});return {transfer:{id}};}
  const [id,step]=path.slice(base.length+1).split('/');const r=records.get(id);assert(r,'unknown transfer');
  if(step==='prepare'){const size=r.input.action==='put'?r.input.size:r.content.length,digest=r.input.action==='put'?r.input.content_sha256:sha(r.content);r.command={version:2,transfer_id:id,action:r.input.action,name:r.input.name,size:r.input.size,max_bytes:r.input.max_bytes,content_sha256:r.input.content_sha256};r.descriptor={version:2,transfer_id:id,command_sha256:'d'.repeat(64),size,content_sha256:digest};return {id,phase:'prepared',descriptor:r.descriptor,command:r.command};}
  if(step==='tickets')return {ticket:'ticket-'+id};
  if(step==='commit'){if(fault==='commit')throw Error('commit lost');const bytes=uploads.get(id);assert.equal(sha(bytes),r.descriptor.content_sha256);stored.set(r.input.name,bytes);return {id,phase:'committed',descriptor:r.descriptor,command:r.command,receipt:receipt(r,'committed')};}
  if(fault==='released'||fault==='releasing'){
   if(step==='release'&&!r.releaseLost){r.releaseLost=true;throw Error('release reply lost');}
   if(!step&&method==='GET'&&r.releaseLost){
    if(fault==='releasing')return {id,phase:'releasing',descriptor:r.descriptor,command:r.command};
    return {id,phase:'released',descriptor:r.descriptor,command:r.command,receipt:receipt(r,'released')};
   }
  }
  if(step==='release')return {id,phase:'released',descriptor:r.descriptor,command:r.command,receipt:receipt(r,'released')};
  throw Error('unexpected '+method+' '+path);
 }
 function webSocket(url){
  const id=new URL(url).pathname.split('/').at(-2),r=records.get(id);const meta=v=>{const b=new TextEncoder().encode(JSON.stringify(v)),m=new Uint8Array(b.length+4);new DataView(m.buffer).setUint32(0,b.length);m.set(b,4);return m;};
  const ws={protocol:'shapebox-file-stream-v2',readyState:1,bufferedAmount:0,sent:[],close(){this.readyState=3;},
   deliver(bytes){setTimeout(()=>ws.onmessage?.({data:bytes.buffer.slice(bytes.byteOffset,bytes.byteOffset+bytes.byteLength)}),0);},
   send(data){
    if(typeof data==='string'){assert.equal(JSON.parse(data).ticket,'ticket-'+id);if(r.input.action==='get'){for(let p=0;p<r.content.length;p+=65536){const f=frame(p,r.content.subarray(p,p+65536));ws.deliver(f.subarray(0,12));ws.deliver(f.subarray(12));}ws.deliver(frame(r.content.length));ws.deliver(meta({state:'streamed',descriptor:r.descriptor,command:r.command,receipt:receipt(r,'streamed')}));}return;}
    ws.sent.push(Buffer.from(data));const all=Buffer.concat(ws.sent);let p=0;const parts=[];
    while(all.length-p>=12){const n=all.readUInt32BE(p+8);if(all.length-p<12+n)return;if(n===0){uploads.set(id,Buffer.concat(parts));ws.deliver(meta({state:'prepared',descriptor:r.descriptor,command:r.command}));return;}parts.push(all.subarray(p+12,p+12+n));p+=12+n;}
   }};
  setTimeout(()=>ws.onopen?.(),0);return ws;
 }
 return {api,webSocket};
}

// Minimal fake Playwright page over the real FileStreamUI DOM contract.
async function dashboard(stored,fault){
 const dir=await mkdtemp(join(tmpdir(),'workflow-files-'));const elements=new Map(),blobs=new Map(),saves=[];let waiter=null;
 const el=id=>{if(!elements.has(id))elements.set(id,{id,value:'',files:[],disabled:false,hidden:id==='file-transfer-panel',textContent:'',listeners:{},addEventListener(k,f){this.listeners[k]=f;},removeEventListener(k,f){if(this.listeners[k]===f)delete this.listeners[k];}});return elements.get(id);};
 const fake=server(stored,fault);
 class Controller extends FileStreamController{constructor(o){super({...o,webSocket:fake.webSocket});}}
 const context={window:{},FileStreamController:Controller,PUBLISH_REFUSED,REFUSED_BEFORE_OPEN,TRANSFER_CLOSE_MESSAGES,Blob,crypto:{randomUUID:()=>randomBytes(16).toString('hex')},URL:{createObjectURL:b=>{const u='blob:'+blobs.size;blobs.set(u,b);return u;},revokeObjectURL:u=>blobs.delete(u)},document:{createElement:()=>({click(){saves.push(this);waiter?.(this);}})}};
 vm.runInNewContext(uiSource,context);
 const open=()=>{el('file-transfer-panel').hidden=false;new context.window.AgentsFileStreamUI({element:el,api:fake.api,project,machine});};
 const locator=selector=>{const id=selector.replace(/^#/,'');assert(/^#[a-z-]+$/.test(selector),'unsupported selector '+selector);const e=el(id);return {
  async fill(v){assert(!e.disabled);e.value=v;},
  async setInputFiles(f){assert(!e.disabled);e.files=[new Blob([f.buffer],{type:f.mimeType})];},
  async click(){assert(!e.disabled,'click on disabled '+id);e.listeners.click?.();},
  async waitFor({state}){assert.equal(state,'visible');assert.equal(e.hidden,false);},
 };};
 const page={
  locator,
  async evaluate(fn,arg){const saved=globalThis.document;globalThis.document={getElementById:el};try{return fn(arg);}finally{globalThis.document=saved;}},
  waitForEvent(kind){assert.equal(kind,'download');return new Promise((done,fail)=>{const t=setTimeout(()=>fail(Error('no download')),5000);waiter=async link=>{clearTimeout(t);waiter=null;const path=join(dir,link.download);await writeFile(path,Buffer.from(await blobs.get(link.href).arrayBuffer()));done({failure:async()=>null,path:async()=>path});};});},
 };
 const adapter=new BrowserAdapter();adapter.row=()=>({getByRole:(role,{name})=>({async click(){assert.equal(role,'button');assert.equal(name,'Workspace files');open();}})});
 return {adapter,page,el,saves,close:()=>rm(dir,{recursive:true})};
}

const request=()=>{const marker='1'.repeat(32),bytes=randomBytes(65536);return {q:{project_id:project,machine_id:machine,receipt_id:'e'.repeat(32),file_name:'workflow-'+marker,file_sha256:sha(bytes)},stored:new Map([['workflow-'+marker,bytes]])};};

test('file_browser passes on the shipped dashboard upload/download success path',async()=>{
 const {q,stored}=request();const d=await dashboard(stored);
 try{
  const checks={};await d.adapter.files(d.page,q,checks);
  assert.deepEqual(checks,{file_upload_download_hash:true});
  assert.equal(d.el('file-transfer-status').textContent,fileTransferSignals.success);
  assert.equal(stored.get('browser-'+q.receipt_id).length,65536);assert.equal(d.saves.length,2);
 }finally{await d.close();}
});

for(const phase of ['released','releasing']){
 test('recovered download offers explicit Save after '+phase+' status',async()=>{
  const {q,stored}=request(),d=await dashboard(stored,phase);
  try{
   const checks={};
   await assert.rejects(d.adapter.files(d.page,q,checks),/did not verify/);
   assert.deepEqual(checks,{});
   const status=d.el('file-transfer-status'),id=d.el('file-transfer-id').textContent;
   const click=async action=>{
    await d.page.locator('#file-transfer-'+action).click();
    await new Promise(resolve=>setImmediate(resolve));
   };
   assert.equal(d.el('file-transfer-save').disabled,true);
   await click('status-check');
   if(phase==='releasing'){
    assert.match(status.textContent,/^Release is pending.*retry the same transfer/);
    assert.equal(d.el('file-transfer-save').disabled,true);
    assert.equal(d.el('file-transfer-download').disabled,true);
    await click('retry');
   }
   assert.equal(status.textContent,'Download verified. Choose Save verified file.');
   assert.equal(d.el('file-transfer-id').textContent,id);
   assert.equal(d.el('file-transfer-retry').disabled,true);
   assert.equal(d.el('file-transfer-status-check').disabled,true);
   assert.equal(d.saves.length,0);
   const saved=d.page.waitForEvent('download');
   await click('save');
   assert.equal(sha(readFileSync(await (await saved).path())),q.file_sha256);
   assert.equal(d.saves.length,1);
  }finally{await d.close();}
 });
}

test('file_browser fails fast, not on timeout, when the upload commit is lost',async()=>{
 const {q,stored}=request();const d=await dashboard(stored,'commit');
 try{
  const checks={};const started=Date.now();
  await assert.rejects(d.adapter.files(d.page,q,checks),/did not verify/);
  assert(Date.now()-started<10000);assert.deepEqual(checks,{});
  assert.match(d.el('file-transfer-status').textContent,/^Transfer outcome needs checking/);
 }finally{await d.close();}
});

test('file_browser fails when the CLI file is missing (download refused)',async()=>{
 const {q}=request();const d=await dashboard(new Map());
 try{const checks={};await assert.rejects(d.adapter.files(d.page,q,checks),/did not verify/);assert.deepEqual(checks,{});}finally{await d.close();}
});

test('file_browser times out as a failure when the dashboard never settles',async()=>{
 const adapter=new BrowserAdapter();let reads=0;
 const page={async evaluate(){reads++;return {status:'Uploading…',id:'',upload_disabled:true,cancel_disabled:false,retry_disabled:true,save_disabled:true};}};
 await assert.rejects(adapter.transferSettled(page,'','put',600),e=>e.name==='TimeoutError');assert(reads>1);
});

test('transfer outcome classification is exact and fail-closed',()=>{
 const id='Transfer '+'c'.repeat(32),prior='Transfer '+'9'.repeat(32);
 const ok={status:'Transfer verified.',id,upload_disabled:false,cancel_disabled:true,retry_disabled:true,save_disabled:true};
 assert.equal(transferOutcome(ok,'','put'),'success');
 assert.equal(transferOutcome({...ok,save_disabled:false},prior,'get'),'success');
 // Stale success from the previous transfer, or the untouched idle panel, is not this transfer.
 assert.equal(transferOutcome({...ok,id:prior},prior,'put'),'pending');
 assert.equal(transferOutcome({...ok,status:fileTransferSignals.idle,id:''},'','get'),'pending');
 for(const status of fileTransferSignals.inProgress)assert.equal(transferOutcome({...ok,status},'','put'),'pending');
 for(const status of ['Upload committed.','Transfer released.','Transfer canceled before dispatch.','Transfer status: prepared','Choose a file of at most 64 MiB.','Enter one workspace filename using letters, numbers, dots, underscores or hyphens.','Transfer outcome needs checking. Check status or retry the same transfer; do not create a replacement.','','transfer verified.'])
  assert.equal(transferOutcome({...ok,status},prior,'put'),'failure',status);
 for(const change of [{id:''},{id:'Transfer x'},{upload_disabled:true},{cancel_disabled:false},{retry_disabled:false},{save_disabled:false}])
  assert.equal(transferOutcome({...ok,...change},prior,'put'),'failure',JSON.stringify(change));
 assert.equal(transferOutcome(ok,prior,'get'),'failure');
 assert.throws(()=>transferOutcome(ok,'','other'));
});
