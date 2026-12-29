// Synthetic control plane for memory_probe.py only; never product acceptance.
// It serves the dashboard exactly as internal/httpapi ships it (page, script and
// styles from assets.go, embedded modules and vendor files from the package
// directory) and fakes the session, inventory, terminal, file-stream and
// desktop (RFB 3.8, security None, raw encoding) protocols that the adapter
// drives. Loopback TLS only; the probe supplies a throwaway CA and server key.
//
// The desktop is one machine-wide scene modelled on the actual image (Xfce from
// build-desktop-rootfs.sh, no xfce4-appfinder): top panel with a clock, bottom
// dock whose Terminal launcher opens a terminal, Ctrl+Alt+T opening a terminal,
// and a fixed 128x128 animated region that keeps framebuffer traffic flowing.
// Keys reach only the focused terminal; a new terminal takes focus when it maps.
// The desktop terminal executes exactly the adapter's marker and Firefox lines,
// and the dashboard terminal evaluates the adapter's marker and Firefox checks
// against that scene, so a keystroke typed before a window exists is lost.
// cfg.desktop (all optional): terminal_delay_ms (default 1500), terminal
// ('never' to never map one), shortcut (false disables Ctrl+Alt+T), dock (false
// disables the dock), appfinder (true maps an Alt+F2 launcher), focus_new
// (false: a new terminal needs a click), inert (true: terminals ignore keys),
// firefox_delay_ms (default 1500), release_delay_ms (default 250),
// ticket_ttl_ms (default 30000, the product's ticket lifetime),
// view_upgrade_status (test only: answer view-mode attach upgrades with this
// HTTP status, as the gateway does for an authorization refusal).
//
// Like the control plane (internal/machines/desktop_ticket.go), the machine has
// at most one live desktop attachment across every session and mode. A ticket
// presented while another attachment is live is refused without being
// consumed. The default models an untyped drop (1006) for the adapter
// tests. typed_busy sends the current gateway close (4409, attachment_busy)
// for dashboard retry tests. An attachment is released
// release_delay_ms after its socket closes, because the gateway can close the
// browser socket before it releases the attachment. Revoking the desktop
// session (DELETE) revokes its attachment at once, as the product does.
// Product limits the fake also enforces (409 quota_exceeded): a desktop session
// holds at most 2 unconsumed live tickets (a refused attach leaves its ticket
// unconsumed until it expires), and a machine or an authenticated session has
// at most 4 live (unrevoked, unexpired) desktop sessions; machine stop does not
// revoke them (internal/machines/desktop.go).
import https from 'node:https';
import {readFileSync,existsSync} from 'node:fs';
import {resolve,extname} from 'node:path';
import {fileURLToPath} from 'node:url';
import {createHash,randomBytes} from 'node:crypto';

const [keyFile,certFile,portArg,configFile]=process.argv.slice(2);
const httpapi=fileURLToPath(new URL('../../../internal/httpapi',import.meta.url));
const assetsGo=readFileSync(resolve(httpapi,'assets.go'),'utf8');
const literal=name=>{const start=assetsGo.indexOf('const '+name+' = `')+('const '+name+' = `').length;return assetsGo.slice(start,assetsGo.indexOf('`',start));};
const dashboard={'/':literal('page'),'/app.js':literal('script'),'/app.css':literal('styles')};
// Match serveAccountAsset in internal/httpapi/account_assets.go.
dashboard['/account-ui.js']=Buffer.concat([
 readFileSync(resolve(httpapi,'account_ui.js')),
 Buffer.from('\n'),
 readFileSync(resolve(httpapi,'membership_ui.js')),
]);
const modules=new Set(['terminal-controller','terminal-ui','desktop-ui','file-stream-ui','file-stream-controller','android-ui','preview-ui','idle-ui']);
const cfg=JSON.parse(readFileSync(configFile,'utf8'));
// cfg: {project, foreign, machine, template, node, users:{operator,viewer,foreign}, fb:{w,h}}
const P=cfg.project,F=cfg.foreign,M=cfg.machine;
let generation=1,running=true,deleted=false;
const D={terminal_delay_ms:1500,firefox_delay_ms:1500,release_delay_ms:250,ticket_ttl_ms:30000,shortcut:true,dock:true,appfinder:false,focus_new:true,...(cfg.desktop||{})};
const log=(...a)=>{if(process.env.MEMORY_PROBE_VERBOSE)console.error(new Date().toISOString(),...a);};
const stats={requests:0,terminalReads:0,desktopFrames:0,desktopBytes:0,transfers:0};
const attachments=new Set(),outside={},attach={refused:0,max_live:0,ticket_quota:0,session_quota:0};
const DESKTOP_SESSION_MS=30*60*1000;
// POST wraps the record. GET and DELETE return the record directly
// (internal/httpapi/desktop.go). Match the fixed Linux display policy.
function desktopRecord(d,phase){
 return {id:d.id,phase,discovery:{version:1,session_id:d.id,project_id:P,machine_id:M,mode:d.mode,
  policy_id:'rfb3.8-raw-v1',pixel_format:'rgb888-le32',width:1280,height:800},
  ...(phase==='revoked'?{revoked_at:new Date().toISOString()}:{})};
}
const liveTickets=d=>{const now=Date.now();for(const [t,until] of d.tickets)if(until<=now)d.tickets.delete(t);return d.tickets.size;};
const liveSessions=filter=>[...desktops.values()].filter(d=>d.expires>Date.now()&&filter(d)).length;
const sha=b=>createHash('sha256').update(b).digest('hex');
const roleOf=req=>{const m=/__Host-shapebox=([a-z]+)/.exec(req.headers.cookie||'');return m&&cfg.users[m[1]]?m[1]:null;};
const json=(res,status,value)=>{res.statusCode=status;res.setHeader('content-type','application/json');res.end(JSON.stringify(value));};
const types={'.js':'text/javascript; charset=utf-8','.css':'text/css','.html':'text/html; charset=utf-8','.json':'application/json'};
const stored=new Map([[cfg.file_name,Buffer.from(cfg.file_hex,'hex')]]);
const transfers=new Map();let serial=0;
const desktops=new Map();const terminals=new Map();const sockets=new Set();

function machine(){return {id:M,project_id:P,desired_state:deleted?'deleted':running?'running':'stopped',observed_state:deleted?'deleted':running?'running':'stopped',runtime_current:running&&!deleted,generation,observed_at:new Date().toISOString(),template_id:cfg.template,node_id:cfg.node,runtime_stopped_at:running?undefined:new Date().toISOString()};}
function member(role,project){return project===P?(role==='operator'||role==='viewer'):project===F&&role==='foreign';}

// ---- minimal WebSocket server framing ----
function wsAccept(req,socket,protocol){
 const accept=createHash('sha1').update(req.headers['sec-websocket-key']+'258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
 socket.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: '+accept+'\r\nSec-WebSocket-Protocol: '+protocol+'\r\n\r\n');
 socket.setNoDelay(true);sockets.add(socket);socket.on('close',()=>sockets.delete(socket));socket.on('error',()=>{});
 let buf=Buffer.alloc(0),fragments=[],fragOp=0;const ws={socket,onmessage:null,onclose:null,closed:false,
  send(data,binary=Buffer.isBuffer(data)){if(ws.closed)return;const payload=Buffer.isBuffer(data)?data:Buffer.from(data);let head;if(payload.length<126)head=Buffer.from([binary?0x82:0x81,payload.length]);else if(payload.length<65536){head=Buffer.alloc(4);head[0]=binary?0x82:0x81;head[1]=126;head.writeUInt16BE(payload.length,2);}else{head=Buffer.alloc(10);head[0]=binary?0x82:0x81;head[1]=127;head.writeBigUInt64BE(BigInt(payload.length),2);}socket.write(Buffer.concat([head,payload]));},
  close(code=1000,reason=''){if(ws.closed)return;ws.closed=true;const b=Buffer.alloc(2+Buffer.byteLength(reason));b.writeUInt16BE(code);b.write(reason,2);socket.write(Buffer.concat([Buffer.from([0x88,b.length]),b]));socket.end();ws.onclose?.();},
  // Like the gateway's CloseNow: no close frame, no reason.
  drop(){if(ws.closed)return;ws.closed=true;socket.destroy();ws.onclose?.();}};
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
function refuse(socket,status,error){const body=error?JSON.stringify({error}):'';socket.end('HTTP/1.1 '+status+' Forbidden\r\nContent-Length: '+body.length+'\r\nConnection: close\r\n\r\n'+body);}

// ---- desktop scene (machine-wide; reset by stop/start/delete) ----
const W=cfg.fb.w,H=cfg.fb.h,fb=Buffer.alloc(W*H*4);
const dock={x:520,y:754,w:240,h:46},dockTerminal={x:548,y:758,w:40,h:36},animation={x:1100,y:560,w:128,h:128},clock={x:1130,y:4,w:60,h:18};
let scene,timers=[];
const desktopSockets=new Set();
// Counters are cumulative for the process; the scene itself resets per boot.
function resetScene(){for(const t of timers)clearTimeout(t);timers=[];scene={windows:[],focus:null,files:new Map(),firefox:false,launcher:null,mods:new Set(),buttons:0,stats:scene?.stats||{terminals:0,shortcut:0,dock:0,alt_f2:0,lost_keys:0,markers:0}};paint();}
function later(ms,fn){const t=setTimeout(()=>{timers.splice(timers.indexOf(t),1);fn();},ms);timers.push(t);}
function fill(x,y,w,h,[r,g,b]){for(let yy=Math.max(0,y);yy<Math.min(H,y+h);yy++)for(let xx=Math.max(0,x);xx<Math.min(W,x+w);xx++){const i=4*(yy*W+xx);fb[i]=b;fb[i+1]=g;fb[i+2]=r;fb[i+3]=0;}}
function damage(x,y,w,h){const r={x:Math.max(0,x),y:Math.max(0,y),w:Math.min(W,x+w)-Math.max(0,x),h:Math.min(H,y+h)-Math.max(0,y)};if(r.w<=0||r.h<=0)return;for(const s of desktopSockets)s.damage(r);}
const glyph=(win,i)=>({x:win.x+6+(i%90)*8,y:win.y+26+Math.floor(i/90)%30*16,w:6,h:12});
function drawWindow(win){fill(win.x,win.y,win.w,20,[220,220,220]);fill(win.x,win.y+20,win.w,win.h-20,win.kind==='firefox'?[250,250,250]:win.kind==='launcher'?[200,200,210]:[0,0,0]);for(let i=0;i<win.text.length;i++){const g=glyph(win,i);fill(g.x,g.y,g.w,g.h,[230,230,230]);}}
// One glyph cell changes per keystroke, as a VNC server would report it.
function drawGlyph(win,i,colour){const g=glyph(win,i);fill(g.x,g.y,g.w,g.h,colour);damage(g.x,g.y,g.w,g.h);}
function paint(){fill(0,0,W,H,[22,34,51]);fill(0,0,W,26,[240,240,240]);fill(dock.x,dock.y,dock.w,dock.h,[235,235,235]);fill(dockTerminal.x,dockTerminal.y,dockTerminal.w,dockTerminal.h,[40,44,52]);for(const w of scene?.windows||[])drawWindow(w);if(scene?.launcher)drawWindow(scene.launcher);damage(0,0,W,H);}
// Like xfwm4 placement, a later terminal is offset well clear of the previous one.
function openTerminal(){if(D.terminal==='never')return;later(D.terminal_delay_ms,()=>{const n=scene.windows.filter(w=>w.kind==='terminal').length;const win={kind:'terminal',x:2+(n%3)*220,y:28+(n%3)*110,w:825,h:513,text:''};scene.windows.push(win);scene.stats.terminals++;if(D.focus_new)scene.focus=win;drawWindow(win);damage(win.x,win.y,win.w,win.h);});}
function closeLauncher(){if(!scene.launcher)return;scene.launcher=null;if(scene.focus?.kind==='launcher')scene.focus=null;paint();}
// Exactly the lines the adapter types into the desktop terminal.
function execute(line){
 const marker=/^printf %s '([0-9a-f]{32})' > '(\/tmp\/workflow-control-[0-9a-f]{32})'$/.exec(line);
 if(marker){scene.files.set(marker[2],marker[1]);scene.stats.markers++;return;}
 if(line==='nohup firefox about:blank >/dev/null 2>&1 &')later(D.firefox_delay_ms,()=>{scene.firefox=true;const win={kind:'firefox',x:300,y:100,w:900,h:600,text:''};scene.windows.push(win);drawWindow(win);damage(win.x,win.y,win.w,win.h);});
}
const printable=k=>k>=0x20&&k<=0x7e?String.fromCharCode(k):null;
function key(down,sym){log('key',down,sym.toString(16),[...scene.mods].join('+'));
 const mod={0xffe3:'ctrl',0xffe4:'ctrl',0xffe9:'alt',0xffea:'alt',0xffe7:'alt',0xffe1:'shift',0xffe2:'shift'}[sym];
 if(mod){down?scene.mods.add(mod):scene.mods.delete(mod);return;}
 if(!down)return;
 if(scene.mods.has('ctrl')&&scene.mods.has('alt')&&(sym===0x74||sym===0x54)){scene.stats.shortcut++;if(D.shortcut)openTerminal();return;}
 if(scene.mods.has('alt')&&sym===0xffbf){scene.stats.alt_f2++;if(D.appfinder)later(300,()=>{scene.launcher={kind:'launcher',x:440,y:300,w:400,h:100,text:''};scene.focus=scene.launcher;drawWindow(scene.launcher);damage(440,300,400,100);});return;}
 const win=scene.focus;if(!win||scene.mods.has('ctrl')||scene.mods.has('alt')||(D.inert&&win.kind==='terminal')){scene.stats.lost_keys++;return;}
 if(sym===0xff1b&&win.kind==='launcher'){closeLauncher();return;}
 if(sym===0xff0d){const line=win.text.slice(win.text.lastIndexOf('\n')+1);if(win.kind==='launcher'){closeLauncher();if(line==='xfce4-terminal --disable-server')openTerminal();return;}if(win.kind==='terminal'){win.text+='\n';execute(line);}return;}
 if(sym===0xff08){if(win.text){win.text=win.text.slice(0,-1);drawGlyph(win,win.text.length,[0,0,0]);}return;}
 const c=printable(sym);if(c===null)return;win.text+=c;drawGlyph(win,win.text.length-1,[230,230,230]);
}
function pointer(mask,x,y){
 const pressed=(mask&1)&&!(scene.buttons&1);scene.buttons=mask;if(!pressed)return;
 const inside=r=>x>=r.x&&x<r.x+r.w&&y>=r.y&&y<r.y+r.h;
 if(D.dock&&inside(dockTerminal)){scene.stats.dock++;openTerminal();return;}
 const hit=[...scene.windows].reverse().find(inside);scene.focus=hit||null;
}
let tick=0;setInterval(()=>{if(!desktopSockets.size)return;tick++;fill(animation.x,animation.y,animation.w,animation.h,[tick*7&255,tick*13&255,tick*29&255]);damage(animation.x,animation.y,animation.w,animation.h);if(tick%100===0){fill(clock.x,clock.y,clock.w,clock.h,[tick/100*40&255,80,80]);damage(clock.x,clock.y,clock.w,clock.h);}},100).unref();
resetScene();

// ---- dashboard terminal fake: echoing tty that executes the adapter's checks ----
// Unquotes `sh -c '<script>'` as typed by the adapter. Marker and Firefox checks
// are evaluated against the desktop scene; every other command succeeds.
function unquote(line){const m=/^sh -c (.*)$/.exec(line);if(!m)return null;let out='',s=m[1],i=0;while(i<s.length){if(s[i]==="'"){const e=s.indexOf("'",i+1);if(e<0)return null;out+=s.slice(i+1,e);i=e+1;}else if(s[i]==='\\'){out+=s[i+1];i+=2;}else return null;}return out;}
function holds(script){
 const marker=/test "\$\(cat '(\/tmp\/workflow-control-[0-9a-f]{32})'(?: 2>\/dev\/null)?\)" = '([0-9a-f]{32})'/.exec(script);
 if(marker)return scene.files.get(marker[1])===marker[2];
 if(script.includes('-contentproc'))return scene.firefox;
 return true;
}
function answer(line){
 const script=unquote(line);if(script===null)return '';
 const nonce=/ '([0-9a-f]{24})'$/.exec(script)?.[1];if(!nonce)return '';
 if(script.startsWith('if '))return '\r\n'+(holds(script.slice(3,script.indexOf('; then ')))?'WF_OK_':'WF_NO_')+nonce+'\r\n';
 if(script.startsWith('set -eu; ')&&script.includes("'WF_DONE_'"))return holds(script)?'\r\nWF_DONE_'+nonce+'\r\n':'\r\n';
 return '';
}
function terminalSocket(ws,t){
 let stage=0;const resp=(extra,req)=>({version:1,session_id:t.id,agent_epoch:t.epoch,request_sha256:sha(req),status:'running',next_sequence:t.sequence,first_offset:0,next_offset:t.out.length,...extra});
 ws.onmessage=raw=>{const req=raw.toString();const f=JSON.parse(req);
  if(stage===0){stage=1;ws.send(JSON.stringify(resp({first_offset:t.out.length},req)));return;}
  if(f.op==='read'){stats.terminalReads++;const from=f.cursor,bytes=t.out.subarray(from,Math.min(t.out.length,from+Math.min(f.max_bytes,12000)));
   const send=()=>ws.send(JSON.stringify(resp({first_offset:0,next_offset:from+bytes.length,...(bytes.length?{data:bytes.toString('base64')}:{})},req)));
   if(bytes.length)send();else setTimeout(()=>{if(t.out.length>from){const b=t.out.subarray(from,Math.min(t.out.length,from+12000));ws.send(JSON.stringify(resp({next_offset:from+b.length,data:b.toString('base64')},req)));}else send();},50);return;}
  if(f.op==='input'){const bytes=Buffer.from(f.data,'base64');t.sequence=f.sequence+1;
   for(const c of bytes){
    if(c===13){const line=t.line;t.line='';t.write('\r\n'+answer(line)+'$ ');continue;}
    const byte=String.fromCharCode(c);
    t.line+=byte;
    if(t.heldEcho!==undefined)t.heldEcho+=byte;
    else t.write(byte);
   }
   ws.send(JSON.stringify(resp({},req)));return;}
  if(f.op==='resize'){t.sequence=f.sequence+1;ws.send(JSON.stringify(resp({rows:f.rows,cols:f.cols},req)));return;}
  if(f.op==='close'){ws.send(JSON.stringify({...resp({},req),status:'closed',closed:true}));return;}
 };
}

// ---- desktop fake: RFB 3.8, security None, raw encoding of the scene ----
// A held incremental request is answered as soon as the scene changes, like a
// real VNC server; a full request always gets the whole framebuffer.
function desktopSocket(ws,d,role){
 let step=0,rfb=Buffer.alloc(0),held=false,dirty=null;
 const sock={damage(r){dirty=dirty?{x:Math.min(dirty.x,r.x),y:Math.min(dirty.y,r.y),w:Math.max(dirty.x+dirty.w,r.x+r.w)-Math.min(dirty.x,r.x),h:Math.max(dirty.y+dirty.h,r.y+r.h)-Math.min(dirty.y,r.y)}:{...r};if(held)setImmediate(flush);}};
 const rect=({x,y,w,h})=>{const head=Buffer.alloc(16);head.writeUInt16BE(1,2);head.writeUInt16BE(x,4);head.writeUInt16BE(y,6);head.writeUInt16BE(w,8);head.writeUInt16BE(h,10);const px=Buffer.alloc(w*h*4);for(let yy=0;yy<h;yy++){const off=4*((y+yy)*W+x);fb.copy(px,4*yy*w,off,off+4*w);}for(let i=3;i<px.length;i+=4)px[i]=255;stats.desktopFrames++;stats.desktopBytes+=px.length;return Buffer.concat([head,px]);};
 function flush(){if(ws.closed||!held||!dirty)return;held=false;const r=dirty;dirty=null;ws.send(rect(r));}
 d.sockets.add(ws);ws.onclose=()=>{d.sockets.delete(ws);desktopSockets.delete(sock);if(attachments.has(ws)){log('desktop attachment closed',d.mode);setTimeout(()=>{attachments.delete(ws);log('desktop attachment released',d.mode);},D.release_delay_ms).unref();}};
 ws.onmessage=(payload)=>{
  if(step===0){const m=JSON.parse(payload.toString());liveTickets(d);if(!m.ticket||!d.tickets.has(m.ticket))return ws.drop();if(attachments.size){attach.refused++;log('desktop attach refused',d.mode,'live',attachments.size);return D.typed_busy?ws.close(4409,'attachment_busy'):ws.drop();}d.tickets.delete(m.ticket);attachments.add(ws);log('desktop attached',d.mode);attach.max_live=Math.max(attach.max_live,attachments.size);ws.send(Buffer.from('RFB 003.008\n'));step=1;return;}
  if(step===1){ws.send(Buffer.from([1,1]));step=2;return;}
  if(step===2){ws.send(Buffer.alloc(4));step=3;return;}
  if(step===3){const init=Buffer.alloc(24+7);init.writeUInt16BE(W,0);init.writeUInt16BE(H,2);init[4]=32;init[5]=24;init[6]=0;init[7]=1;init.writeUInt16BE(255,8);init.writeUInt16BE(255,10);init.writeUInt16BE(255,12);init[14]=16;init[15]=8;init[16]=0;init.writeUInt32BE(7,20);init.write('desktop',24);ws.send(init);step=4;desktopSockets.add(sock);return;}
  rfb=Buffer.concat([rfb,payload]);
  for(;;){if(!rfb.length)break;const t=rfb[0];let n;
   if(t===0)n=20;else if(t===2){if(rfb.length<4)break;n=4+4*rfb.readUInt16BE(2);}else if(t===3)n=10;else if(t===4)n=8;else if(t===5)n=6;else if(t===6){if(rfb.length<8)break;n=8+rfb.readUInt32BE(4);}else if(t===150)n=10;else if(t===248)n=4;else{log('unknown rfb',t);rfb=Buffer.alloc(0);break;}
   if(rfb.length<n)break;const msg=rfb.subarray(0,n);rfb=rfb.subarray(n);
   if((t===4||t===5)&&d.mode==='view'){ws.close(4003,'relay_ended');return;}
   if(t===4)key(msg[1]===1,msg.readUInt32BE(4));
   if(t===5)pointer(msg[1],msg.readUInt16BE(2),msg.readUInt16BE(4));
   if(t===3){if(msg[1]===1){held=true;flush();}else{held=false;dirty=null;ws.send(rect({x:0,y:0,w:W,h:H}));}}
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
  if(!member(role,m[1]))return json(res,403,{error:'unauthorized'});
  const rest=m[2]||'';const manage=role==='operator'||(role==='foreign'&&m[1]===F);
  if(rest==='/machine-templates')return json(res,200,{can_manage:manage,templates:[{id:cfg.template,spec:{name:'linux',vcpus:2,memory_mib:2048,overhead_mib:512,disk_mib:6144,network_mode:'restricted_ipv4_egress'}}]});
  if(rest==='/machines')return json(res,200,{machines:m[1]===P?[machine()]:[]});
  if(rest==='/snapshot-recovery')return json(res,200,{snapshots:[],publications:[],restores:[],observed_at:new Date().toISOString()});
  const mm=/^\/machines\/([0-9a-f]{32})(\/.*)$/.exec(rest);if(!mm||mm[1]!==M||m[1]!==P)return json(res,404,{error:'not_found'});
  const sub=mm[2];
  if(sub==='/terminals'&&req.method==='POST'){if(!manage)return json(res,403,{error:'forbidden'});const t={id:randomBytes(16).toString('hex'),epoch:randomBytes(16).toString('hex'),sequence:1,out:Buffer.from('$ '),line:'',write(s){t.out=Buffer.concat([t.out,Buffer.from(s,'latin1')]);}};terminals.set(t.id,t);return json(res,201,{terminal:{id:t.id}});}
  let tm=/^\/terminals\/([0-9a-f]{32})\/tickets$/.exec(sub);if(tm){if(!terminals.has(tm[1]))return json(res,404,{});return json(res,201,{ticket:randomBytes(32).toString('base64url')});}
  if(sub==='/desktops'&&req.method==='POST'){if(body.mode==='control'&&!manage)return json(res,403,{error:'forbidden'});if(liveSessions(()=>true)>=4||liveSessions(d=>d.role===role)>=4){attach.session_quota++;return json(res,409,{error:'quota_exceeded'});}const d={id:randomBytes(16).toString('hex'),mode:body.mode,role,generation,expires:Date.now()+DESKTOP_SESSION_MS,tickets:new Map(),sockets:new Set()};desktops.set(d.id,d);return json(res,202,{desktop:desktopRecord(d,'pending_discovery'),replayed:false});}
  let dm=/^\/desktops\/([0-9a-f]{32})(\/tickets)?$/.exec(sub);
  if(dm){const d=desktops.get(dm[1]);if(!d)return json(res,404,{});
   if(dm[2]){if(d.generation!==generation||!running)return json(res,409,{error:'conflict'});if(liveTickets(d)>=2){attach.ticket_quota++;return json(res,409,{error:'quota_exceeded'});}const t=randomBytes(32).toString('base64url');d.tickets.set(t,Date.now()+D.ticket_ttl_ms);return json(res,201,{ticket:t});}
   if(req.method==='DELETE'){for(const ws of d.sockets){attachments.delete(ws);ws.close(4403,'revoked');}desktops.delete(d.id);return json(res,200,desktopRecord(d,'revoked'));}
   return json(res,200,desktopRecord(d,'ready'));}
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
 if(m){if(role!=='operator'||!terminals.has(m[3]))return refuse(socket,403,'terminal_denied');return terminalSocket(wsAccept(req,socket,'shapebox-terminal-v1'),terminals.get(m[3]));}
 m=/^\/v1\/projects\/([0-9a-f]{32})\/machines\/([0-9a-f]{32})\/desktops\/([0-9a-f]{32})\/attach$/.exec(path);
 if(m){if(!role||!member(role,m[1])||!desktops.has(m[3]))return refuse(socket,403,'desktop_denied');if(D.view_upgrade_status&&desktops.get(m[3]).mode==='view')return refuse(socket,D.view_upgrade_status);return desktopSocket(wsAccept(req,socket,'shapebox-desktop-v1'),desktops.get(m[3]),role);}
 m=/^\/v1\/projects\/([0-9a-f]{32})\/machines\/([0-9a-f]{32})\/file-transfers\/([0-9a-f]{32})\/stream$/.exec(path);
 if(m){if(role!=='operator')return refuse(socket,403);const r=transfers.get(m[3]);const ws=wsAccept(req,socket,'shapebox-file-stream-v2');let first=true,parts=[],acc=Buffer.alloc(0);
  const meta=v=>{const b=Buffer.from(JSON.stringify(v));const out=Buffer.alloc(b.length+4);out.writeUInt32BE(b.length);b.copy(out,4);return out;};
  const receipt=state=>({version:2,transfer_id:r.id,command_sha256:r.descriptor.command_sha256,descriptor_sha256:sha(Buffer.from(JSON.stringify({version:2,transfer_id:r.id,command_sha256:r.descriptor.command_sha256,size:r.descriptor.size,content_sha256:r.descriptor.content_sha256}))),state,completed_at:new Date().toISOString()});
  const fr=(offset,bytes=Buffer.alloc(0))=>{const h=Buffer.alloc(12);h.writeBigUInt64BE(BigInt(offset));h.writeUInt32BE(bytes.length,8);return Buffer.concat([h,bytes]);};
  ws.onmessage=(data)=>{if(first){first=false;if(r.input.action==='get'){for(let p=0;p<r.content.length;p+=65536){const f=fr(p,r.content.subarray(p,p+65536));ws.send(f.subarray(0,12),true);ws.send(f.subarray(12),true);}ws.send(fr(r.content.length),true);ws.send(meta({state:'streamed',descriptor:r.descriptor,command:r.command,receipt:receipt('streamed')}),true);}return;}
   acc=Buffer.concat([acc,data]);let p=0;while(acc.length-p>=12){const n=acc.readUInt32BE(p+8);if(acc.length-p<12+n)break;if(n===0){r.upload=Buffer.concat(parts);ws.send(meta({state:'prepared',descriptor:r.descriptor,command:r.command}),true);acc=Buffer.alloc(0);return;}parts.push(Buffer.from(acc.subarray(p+12,p+12+n)));p+=12+n;}acc=acc.subarray(p);};
  return;}
 refuse(socket,404);
});
// Control channel on stdin (one word per line): stop (closes desktop streams),
// start (next generation), delete, stats, desktop, and hold/unhold (test only:
// an attachment outside this run, such as another user's, holds the machine).
process.stdin.on('data',b=>{for(const line of b.toString().split('\n').filter(Boolean)){
 if(line==='stop'){running=false;resetScene();for(const d of desktops.values())for(const ws of d.sockets)ws.close(1001);console.log(JSON.stringify({ok:'stop'}));}
 else if(line==='start'){running=true;generation++;resetScene();console.log(JSON.stringify({ok:'start',generation}));}
 else if(line==='delete'){running=false;deleted=true;resetScene();for(const d of desktops.values())for(const ws of d.sockets)ws.close(1001);console.log(JSON.stringify({ok:'delete'}));}
 // Hold only the echo. Reads, input acknowledgements and line accounting continue.
 else if(line==='hold-echo'||line==='release-echo'){
  const [t]=terminals.values();
  if(terminals.size!==1||(line==='hold-echo')!==(t.heldEcho===undefined))throw Error('invalid echo control');
  if(line==='hold-echo')t.heldEcho='';
  else{t.write(t.heldEcho);delete t.heldEcho;}
  console.log(JSON.stringify({ok:line}));
 }
 // The input test types no line breaks. Hash the raw bytes received by the
 // fake TTY, independent of the browser's composition view and screen reader.
 else if(line==='terminal-input')console.log(JSON.stringify([...terminals.values()].map(t=>({length:t.line.length,sha256:sha(Buffer.from(t.line,'latin1'))}))));
 else if(line==='stats')console.log(JSON.stringify(stats));
 else if(line==='hold'){attachments.add(outside);console.log(JSON.stringify({ok:'hold'}));}
 else if(line==='unhold'){attachments.delete(outside);console.log(JSON.stringify({ok:'unhold'}));}
 else if(line==='attachments')console.log(JSON.stringify({live:attachments.size,streams:desktopSockets.size}));
 else if(line==='desktop')console.log(JSON.stringify({...scene.stats,files:scene.files.size,firefox:scene.firefox,windows:scene.windows.length,attach_refused:attach.refused,max_live_attachments:attach.max_live,ticket_quota_refused:attach.ticket_quota,session_quota_refused:attach.session_quota}));}});
server.listen(Number(portArg),'127.0.0.1',()=>console.log(JSON.stringify({listening:server.address().port})));
