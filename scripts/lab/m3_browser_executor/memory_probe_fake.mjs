// Synthetic control plane for memory_probe.py only; never product acceptance.
// It serves the dashboard exactly as internal/httpapi ships it (page, script and
// styles from assets.go, embedded modules and vendor files from the package
// directory) and fakes the session, inventory, terminal, file-stream and
// desktop (RFB 3.8, security None, raw encoding) protocols that the adapter
// drives. Loopback TLS only; the probe supplies a throwaway CA and server key.
import https from 'node:https';
import {readFileSync,existsSync} from 'node:fs';
import {resolve,extname} from 'node:path';
import {createHash,randomBytes} from 'node:crypto';

const [keyFile,certFile,portArg,configFile]=process.argv.slice(2);
const httpapi=resolve(new URL('../../../internal/httpapi',import.meta.url).pathname);
const assetsGo=readFileSync(resolve(httpapi,'assets.go'),'utf8');
const literal=name=>{const start=assetsGo.indexOf('const '+name+' = `')+('const '+name+' = `').length;return assetsGo.slice(start,assetsGo.indexOf('`',start));};
const dashboard={'/':literal('page'),'/app.js':literal('script'),'/app.css':literal('styles')};
const modules=new Set(['terminal-controller','terminal-ui','desktop-ui','file-stream-ui','file-stream-controller','android-ui','preview-ui','idle-ui','account-ui']);
const cfg=JSON.parse(readFileSync(configFile,'utf8'));
// cfg: {project, foreign, machine, template, node, users:{operator,viewer,foreign}, fb:{w,h}}
const P=cfg.project,F=cfg.foreign,M=cfg.machine;
let generation=1,running=true,deleted=false;
const log=(...a)=>{if(process.env.MEMORY_PROBE_VERBOSE)console.error(new Date().toISOString(),...a);};
const stats={requests:0,terminalReads:0,desktopFrames:0,desktopBytes:0,transfers:0};
const sha=b=>createHash('sha256').update(b).digest('hex');
const roleOf=req=>{const m=/__Host-agents-cloud=([a-z]+)/.exec(req.headers.cookie||'');return m&&cfg.users[m[1]]?m[1]:null;};
const json=(res,status,value)=>{res.statusCode=status;res.setHeader('content-type','application/json');res.end(JSON.stringify(value));};
const types={'.js':'text/javascript; charset=utf-8','.css':'text/css','.html':'text/html; charset=utf-8','.json':'application/json'};
const stored=new Map([[cfg.file_name,Buffer.from(cfg.file_hex,'hex')]]);
const transfers=new Map();let serial=0;
const desktops=new Map();const terminals=new Map();const sockets=new Set();

function machine(){return {id:M,desired_state:deleted?'deleted':running?'running':'stopped',observed_state:deleted?'deleted':running?'running':'stopped',runtime_current:running&&!deleted,generation,observed_at:new Date().toISOString(),template_id:cfg.template,node_id:cfg.node,runtime_stopped_at:running?undefined:new Date().toISOString()};}
function member(role,project){return project===P?(role==='operator'||role==='viewer'):project===F&&role==='foreign';}

// ---- minimal WebSocket server framing ----
function wsAccept(req,socket,protocol){
 const accept=createHash('sha1').update(req.headers['sec-websocket-key']+'258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
 socket.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: '+accept+'\r\nSec-WebSocket-Protocol: '+protocol+'\r\n\r\n');
 socket.setNoDelay(true);sockets.add(socket);socket.on('close',()=>sockets.delete(socket));socket.on('error',()=>{});
 let buf=Buffer.alloc(0),fragments=[],fragOp=0;const ws={socket,onmessage:null,onclose:null,closed:false,
  send(data,binary=Buffer.isBuffer(data)){if(ws.closed)return;const payload=Buffer.isBuffer(data)?data:Buffer.from(data);let head;if(payload.length<126)head=Buffer.from([binary?0x82:0x81,payload.length]);else if(payload.length<65536){head=Buffer.alloc(4);head[0]=binary?0x82:0x81;head[1]=126;head.writeUInt16BE(payload.length,2);}else{head=Buffer.alloc(10);head[0]=binary?0x82:0x81;head[1]=127;head.writeBigUInt64BE(BigInt(payload.length),2);}socket.write(Buffer.concat([head,payload]));},
  close(code=1000){if(ws.closed)return;ws.closed=true;const b=Buffer.alloc(2);b.writeUInt16BE(code);socket.write(Buffer.concat([Buffer.from([0x88,2]),b]));socket.end();ws.onclose?.();}};
 socket.on('data',part=>{
  buf=Buffer.concat([buf,part]);
  while(buf.length>=2){let length=buf[1]&127,offset=2;if(length===126){if(buf.length<4)return;length=buf.readUInt16BE(2);offset=4;}else if(length===127){if(buf.length<10)return;length=Number(buf.readBigUInt64BE(2));offset=10;}
   const masked=!!(buf[1]&128);if(masked)offset+=4;if(buf.length<offset+length)return;const fin=!!(buf[0]&128),op=buf[0]&15;const payload=Buffer.from(buf.subarray(offset,offset+length));if(masked){const mask=buf.subarray(offset-4,offset);for(let i=0;i<length;i++)payload[i]^=mask[i%4];}buf=buf.subarray(offset+length);
   if(op===8){if(!ws.closed){ws.closed=true;socket.end(Buffer.from([0x88,0]));ws.onclose?.();}return;}
   if(op===9){socket.write(Buffer.concat([Buffer.from([0x8a,payload.length]),payload]));continue;}if(op===10)continue;
   if(op!==0){fragOp=op;fragments=[];}fragments.push(payload);if(!fin)continue;const all=Buffer.concat(fragments);fragments=[];
   try{ws.onmessage?.(all,fragOp===2);}catch(e){log('ws handler',e);ws.close(1011);}
  }
 });
 socket.on('close',()=>{if(!ws.closed){ws.closed=true;ws.onclose?.();}});
 return ws;
}
function refuse(socket,status){socket.end('HTTP/1.1 '+status+' Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n');}

// ---- terminal fake: echoing tty that answers the adapter's WF_DONE marker ----
function terminalSocket(ws,t){
 let stage=0;const resp=(extra,req)=>({version:1,session_id:t.id,agent_epoch:t.epoch,request_sha256:sha(req),status:'running',next_sequence:t.sequence,first_offset:0,next_offset:t.out.length,...extra});
 ws.onmessage=raw=>{const req=raw.toString();const f=JSON.parse(req);
  if(stage===0){stage=1;ws.send(JSON.stringify(resp({first_offset:t.out.length},req)));return;}
  if(f.op==='read'){stats.terminalReads++;const from=f.cursor,bytes=t.out.subarray(from,Math.min(t.out.length,from+Math.min(f.max_bytes,12000)));
   const send=()=>ws.send(JSON.stringify(resp({first_offset:0,next_offset:from+bytes.length,...(bytes.length?{data:bytes.toString('base64')}:{})},req)));
   if(bytes.length)send();else setTimeout(()=>{if(t.out.length>from){const b=t.out.subarray(from,Math.min(t.out.length,from+12000));ws.send(JSON.stringify(resp({next_offset:from+b.length,data:b.toString('base64')},req)));}else send();},50);return;}
  if(f.op==='input'){const bytes=Buffer.from(f.data,'base64');t.sequence=f.sequence+1;
   for(const c of bytes){if(c===13){const line=t.line;t.line='';let out='\r\n';const m=/WF_DONE_['\\ ]+([0-9a-f]{24})/.exec(line);if(m)out+='\r\nWF_DONE_'+m[1]+'\r\n';t.write(out+'$ ');}else{t.line+=String.fromCharCode(c);t.write(String.fromCharCode(c));}}
   ws.send(JSON.stringify(resp({},req)));return;}
  if(f.op==='resize'){t.sequence=f.sequence+1;ws.send(JSON.stringify(resp({rows:f.rows,cols:f.cols},req)));return;}
  if(f.op==='close'){ws.send(JSON.stringify({...resp({},req),status:'closed',closed:true}));return;}
 };
}

// ---- desktop fake: RFB 3.8, security None, raw encoding ----
function desktopSocket(ws,d,role){
 const W=cfg.fb.w,H=cfg.fb.h;let step=0,rfb=Buffer.alloc(0),pending=null,tick=0;d.sockets.add(ws);ws.onclose=()=>{d.sockets.delete(ws);clearTimeout(pending);};
 const rect=(x,y,w,h,seed)=>{const head=Buffer.alloc(16);head[0]=0;head.writeUInt16BE(1,2);head.writeUInt16BE(x,4);head.writeUInt16BE(y,6);head.writeUInt16BE(w,8);head.writeUInt16BE(h,10);head.writeInt32BE(0,12);const px=Buffer.alloc(w*h*4,seed&255);for(let i=3;i<px.length;i+=4)px[i]=255;stats.desktopFrames++;stats.desktopBytes+=px.length;return Buffer.concat([head,px]);};
 const update=(incremental)=>{if(ws.closed)return;if(!incremental){ws.send(rect(0,0,W,H,40));return;}clearTimeout(pending);pending=setTimeout(()=>{tick++;const s=128;ws.send(rect((tick*37)%(W-s),(tick*53)%(H-s),s,s,tick));},100);};
 ws.onmessage=(payload)=>{
  if(step===0){const m=JSON.parse(payload.toString());if(!m.ticket||!d.tickets.has(m.ticket))return ws.close(1008);d.tickets.delete(m.ticket);ws.send(Buffer.from('RFB 003.008\n'));step=1;return;}
  if(step===1){ws.send(Buffer.from([1,1]));step=2;return;}
  if(step===2){ws.send(Buffer.alloc(4));step=3;return;}
  if(step===3){const init=Buffer.alloc(24+7);init.writeUInt16BE(W,0);init.writeUInt16BE(H,2);init[4]=32;init[5]=24;init[6]=0;init[7]=1;init.writeUInt16BE(255,8);init.writeUInt16BE(255,10);init.writeUInt16BE(255,12);init[14]=16;init[15]=8;init[16]=0;init.writeUInt32BE(7,20);init.write('desktop',24);ws.send(init);step=4;return;}
  rfb=Buffer.concat([rfb,payload]);
  for(;;){if(!rfb.length)break;const t=rfb[0];let n;
   if(t===0)n=20;else if(t===2){if(rfb.length<4)break;n=4+4*rfb.readUInt16BE(2);}else if(t===3)n=10;else if(t===4)n=8;else if(t===5)n=6;else if(t===6){if(rfb.length<8)break;n=8+rfb.readUInt32BE(4);}else if(t===150)n=10;else if(t===248)n=4;else{log('unknown rfb',t);rfb=Buffer.alloc(0);break;}
   if(rfb.length<n)break;const msg=rfb.subarray(0,n);rfb=rfb.subarray(n);
   if((t===4||t===5)&&d.mode==='view'){ws.close(1008);return;}
   if(t===3)update(msg[1]===1);
  }
 };
}

const server=https.createServer({key:readFileSync(keyFile),cert:readFileSync(certFile)},async(req,res)=>{
 stats.requests++;
 try{
  const url=new URL(req.url,'https://x');const path=url.pathname;
  if(req.method==='GET'&&!path.startsWith('/v1/')){
   if(path==='/favicon.ico'){res.statusCode=204;res.end();return;}
   const fixed=dashboard[path==='/login'?'/':path];if(fixed!==undefined){res.setHeader('content-type',types[path.endsWith('.js')?'.js':path.endsWith('.css')?'.css':'.html']);res.end(fixed);return;}
   const named=/^\/([a-z-]+)\.js$/.exec(path);const file=named&&modules.has(named[1])?resolve(httpapi,named[1].replaceAll('-','_')+'.js'):path.startsWith('/vendor/')?resolve(httpapi,'.'+path):null;
   if(!file||!file.startsWith(resolve(httpapi,named?'.':'vendor')+'/')||!existsSync(file)){res.statusCode=404;res.end();return;}
   res.setHeader('content-type',types[extname(file)]||'application/octet-stream');res.end(readFileSync(file));return;
  }
  if(path==='/v1/oidc/config')return json(res,200,{enabled:false});
  const role=roleOf(req);if(!role)return json(res,401,{error:'unauthenticated'});
  const body=await new Promise(done=>{const c=[];req.on('data',b=>c.push(b));req.on('end',()=>{const s=Buffer.concat(c).toString();try{done(s?JSON.parse(s):{});}catch{done({});}});});
  if(path==='/v1/session')return json(res,200,{user:{id:cfg.users[role],email:role+'@example.test',platform_admin:false},csrf:'csrf-'+role,terminal_relay_enabled:true,desktop_relay_enabled:true,file_stream_enabled:true,preview_enabled:false});
  if(path==='/v1/projects')return json(res,200,{projects:role==='foreign'?[{id:F,name:'Foreign',role:'operator'}]:[{id:P,name:'Workflow',role}]});
  const m=/^\/v1\/projects\/([0-9a-f]{32})(\/.*)?$/.exec(path);if(!m)return json(res,404,{error:'not_found'});
  if(!member(role,m[1]))return json(res,403,{error:'forbidden'});
  const rest=m[2]||'';const manage=role==='operator'||(role==='foreign'&&m[1]===F);
  if(rest==='/machine-templates')return json(res,200,{can_manage:manage,templates:[{id:cfg.template,spec:{name:'linux',vcpus:2,memory_mib:2048,overhead_mib:512,disk_mib:6144,network_mode:'restricted_ipv4_egress'}}]});
  if(rest==='/machines')return json(res,200,{machines:m[1]===P?[machine()]:[]});
  if(rest==='/snapshot-recovery')return json(res,200,{snapshots:[],publications:[],restores:[],observed_at:new Date().toISOString()});
  const mm=/^\/machines\/([0-9a-f]{32})(\/.*)$/.exec(rest);if(!mm||mm[1]!==M||m[1]!==P)return json(res,404,{error:'not_found'});
  const sub=mm[2];
  if(sub==='/terminals'&&req.method==='POST'){if(!manage)return json(res,403,{error:'forbidden'});const t={id:randomBytes(16).toString('hex'),epoch:randomBytes(16).toString('hex'),sequence:1,out:Buffer.from('$ '),line:'',write(s){t.out=Buffer.concat([t.out,Buffer.from(s,'latin1')]);}};terminals.set(t.id,t);return json(res,201,{terminal:{id:t.id}});}
  let tm=/^\/terminals\/([0-9a-f]{32})\/tickets$/.exec(sub);if(tm){if(!terminals.has(tm[1]))return json(res,404,{});return json(res,201,{ticket:randomBytes(32).toString('base64url')});}
  if(sub==='/desktops'&&req.method==='POST'){if(body.mode==='control'&&!manage)return json(res,403,{error:'forbidden'});const d={id:randomBytes(16).toString('hex'),mode:body.mode,generation,tickets:new Set(),sockets:new Set()};desktops.set(d.id,d);return json(res,202,{desktop:{id:d.id}});}
  let dm=/^\/desktops\/([0-9a-f]{32})(\/tickets)?$/.exec(sub);
  if(dm){const d=desktops.get(dm[1]);if(!d)return json(res,404,{});
   if(dm[2]){if(d.generation!==generation||!running)return json(res,409,{error:'conflict'});const t=randomBytes(32).toString('base64url');d.tickets.add(t);return json(res,201,{ticket:t});}
   if(req.method==='DELETE'){for(const ws of d.sockets)ws.close(1000);desktops.delete(d.id);return json(res,200,{desktop:{id:d.id,state:'closed'}});}
   return json(res,200,{desktop:{id:d.id,mode:d.mode}});}
  // file transfers (shape from persistent_workflow_browser_files_test.mjs)
  if(sub==='/file-transfers'&&req.method==='POST'){if(!manage)return json(res,403,{});const content=body.action==='get'?stored.get(body.name):null;if(body.action==='get'&&!content)return json(res,404,{error:'missing'});const id=(++serial).toString(16).padStart(32,'c');transfers.set(id,{id,input:body,content});stats.transfers++;return json(res,201,{transfer:{id}});}
  const fm=/^\/file-transfers\/([0-9a-f]{32})\/(prepare|tickets|commit|release)$/.exec(sub);
  if(fm){const r=transfers.get(fm[1]);if(!r)return json(res,404,{});const receipt=state=>({version:2,transfer_id:r.id,command_sha256:r.descriptor.command_sha256,descriptor_sha256:sha(Buffer.from(JSON.stringify({version:2,transfer_id:r.id,command_sha256:r.descriptor.command_sha256,size:r.descriptor.size,content_sha256:r.descriptor.content_sha256}))),state,completed_at:new Date().toISOString()});
   if(fm[2]==='prepare'){const size=r.input.action==='put'?r.input.size:r.content.length,digest=r.input.action==='put'?r.input.content_sha256:sha(r.content);r.command={version:2,transfer_id:r.id,action:r.input.action,name:r.input.name,size:r.input.size,max_bytes:r.input.max_bytes,content_sha256:r.input.content_sha256};r.descriptor={version:2,transfer_id:r.id,command_sha256:'d'.repeat(64),size,content_sha256:digest};return json(res,200,{id:r.id,phase:'prepared',descriptor:r.descriptor,command:r.command});}
   if(fm[2]==='tickets')return json(res,201,{ticket:'ticket-'+r.id});
   if(fm[2]==='commit'){stored.set(r.input.name,r.upload);return json(res,200,{id:r.id,phase:'committed',descriptor:r.descriptor,command:r.command,receipt:receipt('committed')});}
   if(fm[2]==='release')return json(res,200,{id:r.id,phase:'released',descriptor:r.descriptor,command:r.command,receipt:receipt('released')});}
  log('unhandled',req.method,path);return json(res,404,{error:'not_found'});
 }catch(e){log('error',e);if(!res.headersSent)json(res,500,{});}
});
server.on('upgrade',(req,socket)=>{
 socket.on('error',()=>{});const role=roleOf(req);const path=new URL(req.url,'https://x').pathname;
 let m=/^\/v1\/projects\/([0-9a-f]{32})\/machines\/([0-9a-f]{32})\/terminals\/([0-9a-f]{32})\/attach$/.exec(path);
 if(m){if(role!=='operator'||!terminals.has(m[3]))return refuse(socket,403);return terminalSocket(wsAccept(req,socket,'agents-cloud-terminal-v1'),terminals.get(m[3]));}
 m=/^\/v1\/projects\/([0-9a-f]{32})\/machines\/([0-9a-f]{32})\/desktops\/([0-9a-f]{32})\/attach$/.exec(path);
 if(m){if(!role||!member(role,m[1])||!desktops.has(m[3]))return refuse(socket,403);return desktopSocket(wsAccept(req,socket,'agents-cloud-desktop-v1'),desktops.get(m[3]),role);}
 m=/^\/v1\/projects\/([0-9a-f]{32})\/machines\/([0-9a-f]{32})\/file-transfers\/([0-9a-f]{32})\/stream$/.exec(path);
 if(m){if(role!=='operator')return refuse(socket,403);const r=transfers.get(m[3]);const ws=wsAccept(req,socket,'agents-cloud-file-stream-v2');let first=true,parts=[],acc=Buffer.alloc(0);
  const meta=v=>{const b=Buffer.from(JSON.stringify(v));const out=Buffer.alloc(b.length+4);out.writeUInt32BE(b.length);b.copy(out,4);return out;};
  const receipt=state=>({version:2,transfer_id:r.id,command_sha256:r.descriptor.command_sha256,descriptor_sha256:sha(Buffer.from(JSON.stringify({version:2,transfer_id:r.id,command_sha256:r.descriptor.command_sha256,size:r.descriptor.size,content_sha256:r.descriptor.content_sha256}))),state,completed_at:new Date().toISOString()});
  const fr=(offset,bytes=Buffer.alloc(0))=>{const h=Buffer.alloc(12);h.writeBigUInt64BE(BigInt(offset));h.writeUInt32BE(bytes.length,8);return Buffer.concat([h,bytes]);};
  ws.onmessage=(data)=>{if(first){first=false;if(r.input.action==='get'){for(let p=0;p<r.content.length;p+=65536){const f=fr(p,r.content.subarray(p,p+65536));ws.send(f.subarray(0,12),true);ws.send(f.subarray(12),true);}ws.send(fr(r.content.length),true);ws.send(meta({state:'streamed',descriptor:r.descriptor,command:r.command,receipt:receipt('streamed')}),true);}return;}
   acc=Buffer.concat([acc,data]);let p=0;while(acc.length-p>=12){const n=acc.readUInt32BE(p+8);if(acc.length-p<12+n)break;if(n===0){r.upload=Buffer.concat(parts);ws.send(meta({state:'prepared',descriptor:r.descriptor,command:r.command}),true);acc=Buffer.alloc(0);return;}parts.push(Buffer.from(acc.subarray(p+12,p+12+n)));p+=12+n;}acc=acc.subarray(p);};
  return;}
 refuse(socket,404);
});
// Control channel on stdin (one word per line): stop (closes desktop streams),
// start (next generation), delete, stats.
process.stdin.on('data',b=>{for(const line of b.toString().split('\n').filter(Boolean)){
 if(line==='stop'){running=false;for(const d of desktops.values())for(const ws of d.sockets)ws.close(1001);console.log(JSON.stringify({ok:'stop'}));}
 else if(line==='start'){running=true;generation++;console.log(JSON.stringify({ok:'start',generation}));}
 else if(line==='delete'){running=false;deleted=true;for(const d of desktops.values())for(const ws of d.sockets)ws.close(1001);console.log(JSON.stringify({ok:'delete'}));}
 else if(line==='stats')console.log(JSON.stringify(stats));}});
server.listen(Number(portArg),'127.0.0.1',()=>console.log(JSON.stringify({listening:server.address().port})));
