import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {chmod, mkdtemp, readFile, readdir, realpath, rm, stat, writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {ColdNavigationAdapter} from './m3_fm_cold_navigation.mjs';

// Drive the unchanged BrowserAdapter.desktops sequence with a synthetic
// framebuffer and no browser or network. A PNG header cannot prove navigation.
async function fixture(t, phase='cold_restart') {
  const dir = await realpath(await mkdtemp(join(tmpdir(), 'brw27-')));
  await chmod(dir, 0o700);
  t.after(() => rm(dir, {recursive:true, force:true}));
  const q = {phase, project_id:'p', machine_id:'m', receipt_id:'r', generation:2,
    receipt_path:join(dir,'receipt.json')};
  const checks = {lifecycle_stream_closed:true, stale_generation_refused:true};
  const adapter = new ColdNavigationAdapter();
  adapter.previous = {phase:'initial', generation:1};
  const png = Buffer.alloc(33);
  Buffer.from('89504e470d0a1a0a0000000d49484452','hex').copy(png);
  png.writeUInt32BE(1280,16);png.writeUInt32BE(800,20);
  let clock = 0;
  t.mock.method(Date, 'now', () => clock);
  t.mock.method(performance, 'now', () => clock);
  const fixture = {dir,q,checks,adapter,png,lines:[],frames:0};
  const sockets = [];
  const canvas = {width:1280,height:800,toDataURL:()=>{
    fixture.frames++;
    return 'data:image/png;base64,'+png.toString('base64');
  }};
  fixture.canvas = canvas;
  const page = {
    locator:()=>({click:async()=>{sockets.at(-1).closed=true;},waitFor:async()=>{}}),
    keyboard:{type:async line=>fixture.lines.push(line),press:async()=>{}},
    waitForTimeout:async ms=>{clock+=ms; fixture.onWait?.(sockets);},
    evaluateHandle:async (fn,arg) => {
      const value=await page.evaluate(fn,arg);
      fixture.held=true;
      return {value,dispose:async()=>{fixture.held=false;}};
    },
    evaluate:async (fn,arg) => {
      const originals = new Map(['window','document','WebSocket'].map(k=>[k,Object.getOwnPropertyDescriptor(globalThis,k)]));
      try {
        globalThis.window = {__workflowSockets:sockets,__workflowKeys:{terminal:0}};
        globalThis.document = {activeElement:canvas,querySelector:()=>canvas};
        globalThis.WebSocket = {OPEN:1};
        if(arg?.original?.dispose) arg={...arg,original:arg.original.value};
        return fn(arg);
      } finally {
        for(const [key,descriptor] of originals){
          if(descriptor)Object.defineProperty(globalThis,key,descriptor);else delete globalThis[key];
        }
      }
    },
  };
  adapter.pages = {operator:page,viewer:page};
  adapter.row = ()=>({getByRole:()=>({click:async()=>{}})});
  adapter.attachDesktop = async()=>sockets.push({url:'wss://example.test/desktops/a/attach',
    opened:true,closed:false,messages:1,socket:{readyState:1,send(){}}});
  adapter.desktopTerminal = async()=>({center:[1,1]});
  adapter.clickFrame = adapter.select = async()=>{};
  adapter.poll = async()=>true;
  adapter.closedSocket = async(_,index)=>{sockets[index].closed=true;};
  adapter.api = async()=>({status:200});
  fixture.run = ()=>adapter.desktops(q,checks);
  return fixture;
}

test('initial Firefox launch remains unchanged with no extra evidence',async t=>{
  const f=await fixture(t,'initial');
  await f.run();
  assert.deepEqual(f.lines,['nohup firefox about:blank >/dev/null 2>&1 &']);
  assert.deepEqual(await readdir(f.dir),[]);
});

test('one cold frame after renewal, private and bound to the exact run for manual review',async t=>{
  const f=await fixture(t);
  await f.run();
  assert.equal(f.frames,1);
  assert.equal(f.held,false);
  const record=JSON.parse(await readFile(join(f.dir,'cold-firefox.json')));
  assert.match(record.requested_url,/^https:\/\/www\.kernel\.org\/#[a-f0-9]{16}$/);
  assert.deepEqual(f.lines,[`nohup firefox --new-window '${record.requested_url}' >/dev/null 2>&1 &`]);
  assert.equal(record.review,'required');
  assert.equal(record.after_content_ms,45000);
  assert.equal(record.initial_generation,1);
  for(const key of ['project_id','machine_id','receipt_id','generation','phase'])assert.equal(record[key],f.q[key]);
  assert.deepEqual(await readFile(join(f.dir,record.image)),f.png);
  assert.equal(record.sha256,createHash('sha256').update(f.png).digest('hex'));
  for(const file of [record.image,'cold-firefox.json'])assert.equal((await stat(join(f.dir,file))).mode&0o777,0o600);
  assert(!('firefox_navigated' in f.checks));
  assert(f.checks.firefox_launched && f.checks.revocation_closed);
});

for (const [name,mutate,error] of [
  ['old generation',f=>{f.q.generation=1;},/cold restart/],
  ['missing stale ticket check',f=>{f.checks.stale_generation_refused=false;},/cold restart/],
  ['replacement socket',f=>{f.onWait=s=>s.push({...s[0]});},/renewed cold/],
  ['same-index replacement socket',f=>{f.onWait=s=>{s[0]={...s[0],socket:{...s[0].socket}};};},/unavailable/],
  ['wrong geometry',f=>{f.canvas.width=10;},/unavailable/],
  ['corrupt framebuffer',f=>{f.png[0]=0;},/unexpected cold/],
  ['missing content process',f=>{f.adapter.poll=async()=>false;},/content process/],
  ['crashed page',f=>{f.onWait=()=>{f.adapter.aborted=Error('crashed');};},/crashed/],
])test('no cold evidence on '+name,async t=>{
  const f=await fixture(t);mutate(f);
  await assert.rejects(f.run(),error);
  assert.deepEqual(await readdir(f.dir),[]);
  assert.equal(f.adapter.navigation,null);
  assert(!f.held);
});

test('existing capture is never overwritten',async t=>{
  const f=await fixture(t);
  const path=join(f.dir,'cold-firefox.png');
  await writeFile(path,'existing');
  await assert.rejects(f.run(),/EEXIST/);
  assert.equal(await readFile(path,'utf8'),'existing');
  assert.deepEqual(await readdir(f.dir),['cold-firefox.png']);
});
