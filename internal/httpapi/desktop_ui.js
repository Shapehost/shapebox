// A desktop ticket request is safe to repeat. The control plane answers 503
// node_relay_reconnecting while the node's relay connection is being replaced
// (for example certificate rotation), and 503 node_relay_timeout when the
// node's live relay did not answer this request in time (busy with earlier
// requests); only those answers are retried, boundedly.
const RELAY_RETRIES=2;
const relayReconnecting=error=>error?.status===503&&(error?.message==='node_relay_reconnecting'||error?.message==='node_relay_timeout');
function relayRetryDelay(error,attempt){const advertised=Number(error?.retryAfter);const base=Number.isFinite(advertised)&&advertised>0&&advertised<=5?advertised:1;return Math.min(base*1000*2**attempt,4000);}
async function issueTicket(request,current,wait=ms=>new Promise(r=>setTimeout(r,ms)),notice=()=>{}){
 for(let attempt=0;;attempt++){
  try{return await request();}
  catch(error){if(attempt>=RELAY_RETRIES||!relayReconnecting(error)||!current())throw error;notice();await wait(relayRetryDelay(error,attempt));if(!current())throw Error('Connection superseded');}
 }
}

// Typed gateway close reasons (docs/operator/stream-close-reasons.md). A reason
// counts only with its documented code; anything else is an untyped close.
const STREAM_CLOSE_CODES=Object.freeze({session_ended:4000,idle_timeout:4001,invalid_message:4002,relay_ended:4003,unauthorized:4401,revoked:4403,attachment_busy:4409,ticket_expired:4410,ticket_used:4411,generation_mismatch:4412,session_unavailable:4422,capacity:4429,server_error:4500,node_unavailable:4503,node_timeout:4504,server_shutdown:1001});
const CLOSE_MESSAGES=Object.freeze({
 session_ended:'This desktop session has ended. Close access, then Connect creates a new session.',
 idle_timeout:'Disconnected after 60 seconds without desktop activity. Reconnect explicitly.',
 invalid_message:'The desktop gateway refused the connection request. Reconnect explicitly.',
 relay_ended:'The desktop stream ended. Reconnect checks this session again.',
 unauthorized:'Desktop access is not authorized. Sign in again or ask a project owner for access.',
 revoked:'Desktop access was revoked or lapsed. Reconnect explicitly, or close access and start a new session.',
 attachment_busy:'Another desktop session is attached to this machine. Disconnect it, then reconnect.',
 ticket_expired:'The desktop ticket expired before it was used. Reconnect explicitly.',
 ticket_used:'The desktop ticket was already used. Reconnect explicitly.',
 generation_mismatch:'The machine restarted or moved since this desktop session was created. Close access, then connect again.',
 session_unavailable:'This desktop session is not ready for a connection. Retry shortly.',
 capacity:'The desktop session or gateway is at capacity. Retry shortly.',
 server_error:'The control plane could not attach the desktop. Retry shortly.',
 node_unavailable:'The machine host is unavailable or reconnecting. Retry shortly.',
 node_timeout:'The machine host is busy and did not answer in time; its other streams continue. Retry shortly.',
 server_shutdown:'The control plane is restarting. Reconnect explicitly.'
});
// A refusal before the upgrade is an HTTP answer the browser cannot read.
const REFUSED_BEFORE_OPEN='The desktop gateway refused the connection before it opened (sign-in, access, rate limit or capacity). Reconnect explicitly.';
// attachment_busy is retried once: the gateway releases a machine's previous
// attachment up to ~3 s after that stream closes. Every other reason waits for
// an explicit Connect, which also cancels a pending retry. The delay exceeds
// the pinned M3 browser adapter's own 5 s retry (scripts/lab, PR #435), so the
// adapter's explicit Connect comes first.
// A busy refusal leaves its ticket unconsumed until it expires (30 s), and a
// session holds at most 2 unconsumed tickets. So no automatic retry follows a
// busy refusal while an earlier refused ticket of this panel may still be live:
// that retry would be the third ticket. The pinned adapter waits for exactly
// that expiry in this case, and its explicit Connect must still come first.
const BUSY_RETRY_MS=7000,BUSY_RETRIES=1,REFUSED_TICKET_LIVE_MS=31000;
function closeReason(event){const reason=typeof event?.reason==='string'?event.reason:'';return Object.hasOwn(STREAM_CLOSE_CODES,reason)&&STREAM_CLOSE_CODES[reason]===event?.code?reason:'';}

// Tickets stay in memory and travel only in the first WebSocket message.
// Gateway policy independently enforces viewer input restrictions.
export class DesktopUI {
 constructor({element,api,project,machine,mode,onDismiss,android=false}) {
  this.el=element;this.api=api;this.mode=mode;this.dead=false;this.busy=false;this.serial=0;
  this.base='/v1/projects/'+encodeURIComponent(project)+'/machines/'+encodeURIComponent(machine)+'/desktops';
  this.project=project;this.machine=machine;this.frame=null;this.android=android;this.orientation="portrait";this.width=720;this.height=1280;this.rotationBlocked=false;this.rotationPending=false;this.orientationChanging=false;
  this.el("desktop-orientation-label").hidden=!android;this.el("desktop-orientation").value="portrait";
  const selection=()=>{this.orientationChange({orientation:this.el("desktop-orientation").value,ready:true},{selection:true}).catch(error=>this.state(error.message));};this.el("desktop-orientation").addEventListener("change",selection);this.listeners=[];this.removeOrientation=()=>this.el("desktop-orientation").removeEventListener("change",selection);
  this.key=crypto.randomUUID();this.id=null;this.listeners=[];this.busyRetries=0;this.retryTimer=null;this.busyRefusedAt=[];
  this.bind('desktop-connect',()=>this.connect());
  this.bind('desktop-disconnect',()=>this.disconnect());
  this.bind('desktop-screenshot',()=>this.screenshot());
  this.bind('desktop-close',()=>this.close().catch(()=>this.state('Desktop closure was not confirmed. Retry Close access.')));
  this.bind('desktop-dismiss',()=>{this.dispose();onDismiss?.();});
  this.state('Ready. Connect to the desktop.');
 }
 bind(id,fn){const target=this.el(id);const handler=()=>{Promise.resolve().then(fn).catch(()=>{if(!this.dead)this.state('Desktop unavailable. Retry explicitly or dismiss the panel.');});};target.addEventListener('click',handler);this.listeners.push(()=>target.removeEventListener('click',handler));}
 state(message){if(this.dead)return;this.el('desktop-status').textContent=message;this.el('desktop-orientation').disabled=this.busy||this.orientationChanging||this.rotationPending;this.el('desktop-connect').disabled=this.busy||!!this.socket||this.rotationBlocked;this.el('desktop-disconnect').disabled=!this.socket;this.el('desktop-close').disabled=this.busy||!this.id;this.el('desktop-screenshot').disabled=this.busy||!this.socket||!this.frame;}
 matchesSession(session){
  const d=session?.discovery;
  return typeof session?.id==='string'&&/^[a-f0-9]{32}$/.test(session.id)&&d?.version===1&&
   d.session_id===session.id&&d.project_id===this.project&&d.machine_id===this.machine&&d.mode===this.mode;
 }
 admit(session){
  if(!this.matchesSession(session)||!['pending_discovery','ready'].includes(session.phase)||session.revoked_at!=null)throw Error('Desktop session mismatch');
  const d=session.discovery,landscape=this.orientation==='landscape';
  const android=d.policy_id===(landscape?'android-rfb3.8-raw-landscape-v1':'android-rfb3.8-raw-v1');
  const fixed=!landscape&&!this.android&&d.policy_id==='rfb3.8-raw-v1';
  if(d.pixel_format!=='rgb888-le32'||!(fixed&&d.width===1280&&d.height===800||
     android&&d.width===(landscape?1280:720)&&d.height===(landscape?720:1280)))throw Error('Unexpected display policy');
  // Only a fully validated admission can be reused on the next Connect.
  this.id=session.id;this.android=android;this.width=d.width;this.height=d.height;
 }
 async revoke(id){
  const reply=await this.api(this.base+'/'+encodeURIComponent(id),'DELETE');
  if(!this.matchesSession(reply)||reply.id!==id||reply.phase!=='revoked'||typeof reply.revoked_at!=='string'||!Number.isFinite(Date.parse(reply.revoked_at)))throw Error('Desktop closure unconfirmed');
 }
 async connect({automatic=false}={}){
  if(this.dead||this.busy||this.socket||this.rotationBlocked)return;
  clearTimeout(this.retryTimer);this.retryTimer=null;if(!automatic)this.busyRetries=0;
  this.busy=true;const serial=++this.serial;this.state('Connecting securely…');
  try {
   // Load the viewer only on demand, before creating a session or starting
   // a ticket's short lifetime. The panel may close while modules load.
   const {default:RFB}=await import('/vendor/novnc/core/rfb.js');
   if(this.dead||serial!==this.serial)return;
   if(!this.id){const created=await this.api(this.base,'POST',{key:this.key,mode:this.mode,...(this.orientation==="landscape"?{orientation:"landscape"}:{})});if(this.dead||serial!==this.serial)return;this.admit(created?.desktop);}
   const issued=await issueTicket(()=>this.api(this.base+'/'+encodeURIComponent(this.id)+'/tickets','POST',{}),()=>!this.dead&&serial===this.serial,undefined,()=>this.state('Host connection is renewing. Retrying the same desktop…'));
   if(this.dead||serial!==this.serial)return;
   const url=(location.protocol==='https:'?'wss://':'ws://')+location.host+this.base+'/'+encodeURIComponent(this.id)+'/attach';
   const socket=new WebSocket(url,'shapebox-desktop-v1');this.socket=socket;socket.binaryType='arraybuffer';
   // Registered before the onerror/onclose assignments below, so they run
   // before those handlers (and before noVNC's, which replace them once RFB
   // attaches). They note the close event and whether this panel's own handler
   // is about to handle the event; the listeners registered after the
   // assignments then add the typed close reason.
   let closed=null,opened=false,own=false,ownError=null,ownClose=null;
   socket.addEventListener('error',()=>{own=this.socket===socket&&ownError!==null&&socket.onerror===ownError;});
   socket.addEventListener('close',event=>{closed=event;own=this.socket===socket&&ownClose!==null&&socket.onclose===ownClose;});
   this.timer=setTimeout(()=>{if(this.socket===socket){this.disconnect();this.state('Connection timed out. Reconnect explicitly.');}},15000);
   socket.onopen=()=>{
    if(this.dead||serial!==this.serial){socket.close();return;}
    opened=true;
    let ticket=issued.ticket;issued.ticket=null;socket.send(JSON.stringify({ticket}));ticket=null;
    try {
     const rfb=new RFB(this.el('desktop-screen'),socket,{shared:true});this.rfb=rfb;
     rfb.viewOnly=this.mode==='view';rfb.scaleViewport=true;rfb.resizeSession=false;rfb.clipViewport=false;
     rfb.addEventListener('connect',()=>{if(this.dead||this.socket!==socket)return;clearTimeout(this.timer);this.state(this.mode==='view'?'Connected in view-only mode.':(this.android?'Android control: tap, drag/swipe, Home, Escape, arrows, Enter and Backspace. Use Android applications for literal text input and rotation.':'Connected. Keyboard and pointer control this machine.'));});
     rfb.addEventListener('completeframe',event=>{if(this.dead||!this.android||this.socket!==socket||event.detail.width!==this.width||event.detail.height!==this.height)return;const canvas=this.el('desktop-screen').querySelector('canvas');if(!canvas||canvas.width!==this.width||canvas.height!==this.height)return;const copy=document.createElement('canvas');copy.width=this.width;copy.height=this.height;copy.getContext('2d').drawImage(canvas,0,0);this.frame={canvas:copy,session:this.id,serial:this.serial,socket,captured:Date.now()};this.state(this.el('desktop-status').textContent);});
     rfb.addEventListener('disconnect',()=>{if(this.socket!==socket)return;this.rfb=null;this.disconnect();this.closedBy(closed);});
     rfb.addEventListener('credentialsrequired',()=>{if(this.dead||this.socket!==socket)return;this.disconnect();this.state('Unexpected guest authentication. Connection refused.');});
     rfb.addEventListener('securityfailure',()=>{if(this.dead||this.socket!==socket)return;this.disconnect();this.state('Desktop handshake refused.');});
    } catch {this.disconnect();this.state('Desktop components could not connect.');}
   };
   socket.onerror=()=>{if(this.socket===socket){this.disconnect();this.state('Desktop connection unavailable.');}};
   socket.onclose=()=>{if(this.socket===socket){this.disconnect();this.state('Disconnected. Reconnect checks this session again.');}};
   ownError=socket.onerror;ownClose=socket.onclose;
   socket.addEventListener('error',()=>{if(own&&!opened&&!this.dead)this.state(REFUSED_BEFORE_OPEN);});
   socket.addEventListener('close',event=>{if(own)this.closedBy(event);});
  } catch {if(!this.dead&&serial===this.serial)this.state('Desktop unavailable. Retry the same session explicitly.');}
  finally {if(!this.dead&&serial===this.serial){this.busy=false;this.state(this.el('desktop-status').textContent);}}
 }
 // Runs after the panel disconnected the closed socket; it replaces the
 // generic message with the typed reason and schedules the single busy retry.
 closedBy(event){
  if(this.dead||this.socket)return;const reason=closeReason(event);
  if(reason==='attachment_busy'){
   const now=Date.now(),earlier=this.busyRefusedAt.filter(at=>at+REFUSED_TICKET_LIVE_MS>now);this.busyRefusedAt=[...earlier,now];
   if(this.busyRetries<BUSY_RETRIES&&earlier.length===0){
    this.busyRetries++;this.state(CLOSE_MESSAGES.attachment_busy+' Retrying once in 7 seconds…');
    this.retryTimer=setTimeout(()=>{this.retryTimer=null;this.connect({automatic:true});},BUSY_RETRY_MS);return;
   }
  }
  if(reason)this.state(CLOSE_MESSAGES[reason]);
 }
 disconnect(){this.frame=null;++this.serial;clearTimeout(this.timer);clearTimeout(this.retryTimer);this.retryTimer=null;const socket=this.socket,rfb=this.rfb;this.socket=null;this.rfb=null;this.busy=false;if(rfb){rfb.disconnect();}else if(socket){socket.onopen=socket.onclose=socket.onerror=null;socket.close();}this.el('desktop-screen').replaceChildren();this.state('Disconnected. Reconnect checks this session again.');}
 async orientationChange(value,{selection=false}={}){
  // A missing Android display has no orientation. Retain the viewer's selection while blocked.
  if(!selection&&value.ready===false&&value.orientation===undefined)value={...value,orientation:this.orientation};
  if(this.dead||!["portrait","landscape"].includes(value.orientation))throw Error('Display unavailable');
  if(this.busy||this.orientationChanging||(selection&&this.rotationPending)){
   this.el('desktop-orientation').value=this.orientation;
   throw Error('Resolve the current display operation first');
  }
  this.orientationChanging=true;this.disconnect();this.busy=true;this.rotationBlocked=true;const serial=this.serial;const old=this.id;
  this.state('Closing previous desktop access before display handoff…');
  try {
   if(old){try{await this.revoke(old);}catch{this.state('Previous desktop access could not be closed. Close access before reconnecting.');throw Error('Previous desktop access closure unconfirmed');}}
   if(this.dead||serial!==this.serial)throw Error('Display handoff interrupted');
   this.id=null;this.key=crypto.randomUUID();this.orientation=value.orientation;this.el('desktop-orientation').value=value.orientation;
   this.rotationPending=!value.ready;this.rotationBlocked=this.rotationPending;
   this.state(value.ready?'Display changed. Connect creates a fresh session for the selected orientation.':'Waiting for a ready Android display. Frames, input and screenshot export are unavailable.');
  } finally {
   this.orientationChanging=false;
   if(!this.dead&&serial===this.serial){this.busy=false;this.state(this.el('desktop-status').textContent);}
  }
 }
 async screenshot(){
  const frame=this.frame;if(this.dead||!frame||frame.session!==this.id||frame.serial!==this.serial||frame.socket!==this.socket||!this.socket)return;
  const blob=await new Promise(resolve=>frame.canvas.toBlob(resolve,'image/png'));
  if(!blob||this.dead||this.frame!==frame||frame.session!==this.id||frame.serial!==this.serial||frame.socket!==this.socket)return;
  const url=URL.createObjectURL(blob);try{const link=document.createElement('a');link.href=url;link.download='android-'+this.machine+'-'+frame.session+'-'+frame.captured+'.png';link.click();}finally{URL.revokeObjectURL(url);}
 }
 async close(){if(this.dead||this.busy||!this.id)return;this.disconnect();this.busy=true;this.rotationBlocked=true;const serial=this.serial;this.state('Closing desktop access…');try{await this.revoke(this.id);if(!this.dead&&serial===this.serial){this.id=null;this.key=crypto.randomUUID();this.rotationBlocked=this.rotationPending;this.state(this.rotationPending?'Desktop access closed. Verify the Android display before reconnecting.':'Desktop access closed. Connect creates a new session.');}}finally{if(!this.dead&&serial===this.serial){this.busy=false;this.state(this.el('desktop-status').textContent);}}}
 dispose(){if(this.dead)return;this.removeOrientation?.();this.disconnect();this.dead=true;for(const remove of this.listeners)remove();this.listeners=[];}
}
window.AgentsDesktopUI=DesktopUI;
