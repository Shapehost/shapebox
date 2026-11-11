#!/usr/bin/env node
// Client-only synthetic browser proof. This is not control-plane/runtime evidence.
import http from 'node:http';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';

const source=readFileSync(new URL('../../internal/httpapi/assets.go',import.meta.url),'utf8');
function asset(name){const start=source.indexOf('const '+name+' = `');if(start<0)throw Error('Missing embedded asset');const from=start+('const '+name+' = `').length;return source.slice(from,source.indexOf('`',from));}
const assets={'/':['text/html',asset('page')],'/login':['text/html',asset('page')],'/app.js':['text/javascript',asset('script')],'/app.css':['text/css',asset('styles')]};
const ids={a:'a'.repeat(32),b:'b'.repeat(32)},template='c'.repeat(32);
let revoked=false,serial=0,origin='',closing=false;
const streams=new Map(),projects=new Map(),sockets=new Set();
const counters={stream_opens:0,stream_closes:0,snapshot_reads:0,operation_reads:0,frames:0,duplicate_frames:0,controls:0};
function cursor(p,op,revision){return 'v1:'+Buffer.from(p).toString('base64url')+':'+Buffer.from(op).toString('base64url')+':'+revision;}
function reset(){for(const stream of streams.values())stream.response.end();revoked=false;for(const [label,id]of Object.entries(ids)){serial++;projects.set(id,{label,id,machine_id:(label==='a'?'d':'e').repeat(32),operation_id:serial.toString(16).padStart(32,'0'),status:'pending',revision:0});}}
reset();
function json(response,code,data){response.writeHead(code,{'Content-Type':'application/json','Cache-Control':'no-store'});response.end(JSON.stringify(data));}
function frame(stream,revision){const event={operation_id:stream.operation,type:revision===0?'operation.requested':'operation.transitioned',revision,created_at:new Date().toISOString()};stream.response.write('id: '+cursor(stream.project,stream.operation,revision)+'\nevent: operation\ndata: '+JSON.stringify(event)+'\n\n');counters.frames++;}
function transition(project,status){const p=projects.get(ids[project]);if(!p||!['running','succeeded','failed'].includes(status)||['succeeded','failed'].includes(p.status)||(status==='running'&&p.status!=='pending'))throw Error('Invalid synthetic transition');p.status=status;p.revision++;for(const stream of streams.values()){if(stream.project===p.id&&stream.operation===p.operation_id){frame(stream,p.revision);if(status==='succeeded'||status==='failed')stream.response.end();}}}
async function handler(request,response){
 response.setHeader('Cache-Control','no-store');response.setHeader('X-Content-Type-Options','nosniff');
 if(request.headers.host!==new URL(origin).host||request.headers.origin&&request.headers.origin!==origin){json(response,403,{error:'invalid_origin'});return;}
 const url=new URL(request.url,origin);if(url.search){json(response,400,{error:'query_not_supported'});return;}
 if(request.method==='GET'&&assets[url.pathname]){const[type,body]=assets[url.pathname];response.writeHead(200,{'Content-Type':type,'Content-Security-Policy':"default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'"});response.end(body);return;}
 if(url.pathname==='/__fixture/status'&&request.method==='GET'){json(response,200,{scope:'synthetic browser client only; no control-plane or guest-runtime proof',revoked,counters,active_streams:streams.size,projects:[...projects.values()]});return;}
 if(url.pathname==='/__fixture/control'&&request.method==='POST'){
  let body='';for await(const chunk of request){body+=chunk;if(Buffer.byteLength(body)>1024){json(response,413,{error:'bounded_input'});return;}}
  try{const input=JSON.parse(body);if(input.action==='transition')transition(input.project,input.status);else if(input.action==='revoke'){revoked=true;for(const stream of streams.values())stream.response.end();}else if(input.action==='reset')reset();else if(input.action==='shutdown'){json(response,200,{stopping:true});shutdown();return;}else throw Error();counters.controls++;json(response,200,{ok:true});}catch{json(response,400,{error:'invalid_fixture_control'});}return;
 }
 if(request.method==='POST'&&url.pathname==='/v1/login'){revoked=false;json(response,200,{user:{id:'synthetic-user',email:'synthetic@example.test',platform_admin:false},csrf:'synthetic-noncredential'});return;}
 if(revoked){json(response,401,{error:'unauthorized'});return;}
 if(request.method==='POST'&&url.pathname==='/v1/logout'){revoked=true;for(const stream of streams.values())stream.response.end();response.writeHead(204);response.end();return;}
 if(request.method!=='GET'){json(response,405,{error:'synthetic_read_only'});return;}
 if(url.pathname==='/v1/session'){json(response,200,{user:{id:'synthetic-user',email:'synthetic@example.test',platform_admin:false},csrf:'synthetic-noncredential'});return;}
 if(url.pathname==='/v1/projects'){json(response,200,{projects:[...projects.values()].map(p=>({id:p.id,name:'Synthetic project '+p.label.toUpperCase(),role:'viewer'}))});return;}
 const match=url.pathname.match(/^\/v1\/projects\/([ab]{32})\/(machine-templates|machines|operations\/([0-9a-f]{32})(\/events)?)$/);const p=match&&projects.get(match[1]);if(!p){json(response,404,{error:'not_found'});return;}
 if(match[2]==='machine-templates'){counters.snapshot_reads++;json(response,200,{can_manage:false,templates:[{id:template,spec:{name:'Synthetic Linux',vcpus:1,memory_mib:256,overhead_mib:512,disk_mib:256,snapshot_mib:512,network_mode:'restricted_ipv4_egress'}}]});return;}
 if(match[2]==='machines'){counters.snapshot_reads++;json(response,200,{machines:[{id:p.machine_id,project_id:p.id,template_id:template,generation:1,desired_state:'running',observed_state:p.status==='pending'?'pending':p.status==='failed'?'stopped':'running',runtime_current:p.status==='running'||p.status==='succeeded',current_operation_id:p.operation_id,lifecycle_operation_id:p.operation_id,node_id:'synthetic-node',observed_at:new Date().toISOString()}]});return;}
 if(match[3]!==p.operation_id){json(response,404,{error:'not_found'});return;}
 if(!match[4]){counters.operation_reads++;json(response,200,{ID:p.operation_id,ProjectID:p.id,Status:p.status,Revision:p.revision,ObservedState:{fixture:'synthetic snapshot',status:p.status}});return;}
 if(streams.size>=2){json(response,429,{error:'too_many_streams'});return;}
 let after=-1;if(request.headers['last-event-id']){after=Number(request.headers['last-event-id'].split(':').at(-1));if(!Number.isSafeInteger(after)||after<0||after>p.revision||request.headers['last-event-id']!==cursor(p.id,p.operation_id,after)){json(response,409,{error:'event_cursor_ahead'});return;}}
 response.writeHead(200,{'Content-Type':'text/event-stream','X-Accel-Buffering':'no'});response.write(': synthetic browser fixture\n\n');
 const stream={response,project:p.id,operation:p.operation_id};streams.set(response,stream);counters.stream_opens++;
 const heartbeat=setInterval(()=>response.write(': heartbeat\n\n'),5000),lifetime=setTimeout(()=>response.end(),60000);
 response.once('close',()=>{clearInterval(heartbeat);clearTimeout(lifetime);streams.delete(response);counters.stream_closes++;});
 for(let revision=after+1;revision<=p.revision;revision++){frame(stream,revision);if(revision===0){frame(stream,0);counters.duplicate_frames++;}} // deliberately duplicate initial event
 if(p.status==='succeeded'||p.status==='failed')response.end();
}
const server=http.createServer((req,res)=>{handler(req,res).catch(()=>{if(!res.headersSent)json(res,500,{error:'fixture_failed'});else res.destroy();});});
server.requestTimeout=15000;server.headersTimeout=10000;server.maxHeadersCount=32;
server.on('connection',socket=>{sockets.add(socket);socket.once('close',()=>sockets.delete(socket));});
const lifetime=setTimeout(shutdown,600000);
function shutdown(){if(closing)return;closing=true;clearTimeout(lifetime);for(const stream of streams.values())stream.response.end();server.close();for(const socket of sockets)socket.destroy();}
process.on('SIGINT',shutdown);process.on('SIGTERM',shutdown);
server.listen(0,'127.0.0.1',()=>{origin='http://127.0.0.1:'+server.address().port;console.log(JSON.stringify({origin,scope:'synthetic browser client only; no control-plane or guest-runtime proof',assets_sha256:createHash('sha256').update(source).digest('hex'),max_seconds:600,controls:'/__fixture/control',status:'/__fixture/status'}));});
