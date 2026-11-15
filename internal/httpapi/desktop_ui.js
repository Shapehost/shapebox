import RFB from '/vendor/novnc/core/rfb.js';

// Tickets stay in memory and travel only in the first WebSocket message.
// Gateway policy independently enforces viewer input restrictions.
export class DesktopUI {
 constructor({element,api,project,machine,mode,onDismiss}) {
  this.el=element;this.api=api;this.mode=mode;this.dead=false;this.busy=false;this.serial=0;
  this.base='/v1/projects/'+encodeURIComponent(project)+'/machines/'+encodeURIComponent(machine)+'/desktops';
  this.machine=machine;this.frame=null;
  this.key=crypto.randomUUID();this.id=null;this.listeners=[];
  this.bind('desktop-connect',()=>this.connect());
  this.bind('desktop-disconnect',()=>this.disconnect());
  this.bind('desktop-screenshot',()=>this.screenshot());
  this.bind('desktop-close',()=>this.close());
  this.bind('desktop-dismiss',()=>{this.dispose();onDismiss?.();});
  this.state('Ready. Connect to the desktop.');
 }
 bind(id,fn){const target=this.el(id);const handler=()=>{Promise.resolve().then(fn).catch(()=>{if(!this.dead)this.state('Desktop unavailable. Retry explicitly or dismiss the panel.');});};target.addEventListener('click',handler);this.listeners.push(()=>target.removeEventListener('click',handler));}
 state(message){if(this.dead)return;this.el('desktop-status').textContent=message;this.el('desktop-connect').disabled=this.busy||!!this.socket;this.el('desktop-disconnect').disabled=!this.socket;this.el('desktop-close').disabled=this.busy||!this.id;this.el('desktop-screenshot').disabled=this.busy||!this.socket||!this.frame;}
 async connect(){
  if(this.dead||this.busy||this.socket)return;
  this.busy=true;const serial=++this.serial;this.state('Connecting securely…');
  try {
   if(!this.id){const created=await this.api(this.base,'POST',{key:this.key,mode:this.mode});if(this.dead||serial!==this.serial)return;this.id=created.desktop.id;this.android=created.desktop.discovery?.policy_id==='android-rfb3.8-raw-v1';}
   const issued=await this.api(this.base+'/'+encodeURIComponent(this.id)+'/tickets','POST',{});
   if(this.dead||serial!==this.serial)return;
   const url=(location.protocol==='https:'?'wss://':'ws://')+location.host+this.base+'/'+encodeURIComponent(this.id)+'/attach';
   const socket=new WebSocket(url,'agents-cloud-desktop-v1');this.socket=socket;socket.binaryType='arraybuffer';
   this.timer=setTimeout(()=>{if(this.socket===socket){this.disconnect();this.state('Connection timed out. Reconnect explicitly.');}},15000);
   socket.onopen=()=>{
    if(this.dead||serial!==this.serial){socket.close();return;}
    let ticket=issued.ticket;issued.ticket=null;socket.send(JSON.stringify({ticket}));ticket=null;
    try {
     const rfb=new RFB(this.el('desktop-screen'),socket,{shared:true});this.rfb=rfb;
     rfb.viewOnly=this.mode==='view';rfb.scaleViewport=true;rfb.resizeSession=false;rfb.clipViewport=false;
     rfb.addEventListener('connect',()=>{if(this.dead||this.socket!==socket)return;clearTimeout(this.timer);this.state(this.mode==='view'?'Connected in view-only mode.':(this.android?'Android control: tap, drag/swipe, Home, Escape, arrows, Enter and Backspace. Text entry is unavailable.':'Connected. Keyboard and pointer control this machine.'));});
     rfb.addEventListener('completeframe',event=>{if(this.dead||this.socket!==socket||event.detail.width!==720||event.detail.height!==1280)return;const canvas=this.el('desktop-screen').querySelector('canvas');if(!canvas||canvas.width!==720||canvas.height!==1280)return;const copy=document.createElement('canvas');copy.width=720;copy.height=1280;copy.getContext('2d').drawImage(canvas,0,0);this.frame={canvas:copy,session:this.id,serial:this.serial,socket,captured:Date.now()};this.state(this.el('desktop-status').textContent);});
     rfb.addEventListener('disconnect',()=>{if(this.socket!==socket)return;this.rfb=null;this.disconnect();this.state('Disconnected. Reconnect checks this session again.');});
     rfb.addEventListener('credentialsrequired',()=>{if(this.dead||this.socket!==socket)return;this.disconnect();this.state('Unexpected guest authentication. Connection refused.');});
     rfb.addEventListener('securityfailure',()=>{if(this.dead||this.socket!==socket)return;this.disconnect();this.state('Desktop handshake refused.');});
    } catch {this.disconnect();this.state('Desktop components could not connect.');}
   };
   socket.onerror=()=>{if(this.socket===socket){this.disconnect();this.state('Desktop connection unavailable.');}};
   socket.onclose=()=>{if(this.socket===socket){this.disconnect();this.state('Disconnected. Reconnect checks this session again.');}};
  } catch {if(!this.dead&&serial===this.serial)this.state('Desktop unavailable. Retry the same session explicitly.');}
  finally {if(!this.dead&&serial===this.serial){this.busy=false;this.state(this.el('desktop-status').textContent);}}
 }
 disconnect(){this.frame=null;++this.serial;clearTimeout(this.timer);const socket=this.socket,rfb=this.rfb;this.socket=null;this.rfb=null;this.busy=false;if(rfb){rfb.disconnect();}else if(socket){socket.onopen=socket.onclose=socket.onerror=null;socket.close();}this.el('desktop-screen').replaceChildren();this.state('Disconnected. Reconnect checks this session again.');}
 async screenshot(){
  const frame=this.frame;if(this.dead||!frame||frame.session!==this.id||frame.serial!==this.serial||frame.socket!==this.socket||!this.socket)return;
  const blob=await new Promise(resolve=>frame.canvas.toBlob(resolve,'image/png'));
  if(!blob||this.dead||this.frame!==frame||frame.session!==this.id||frame.serial!==this.serial||frame.socket!==this.socket)return;
  const url=URL.createObjectURL(blob);try{const link=document.createElement('a');link.href=url;link.download='android-'+this.machine+'-'+frame.session+'-'+frame.captured+'.png';link.click();}finally{URL.revokeObjectURL(url);}
 }
 async close(){if(this.dead||this.busy||!this.id)return;this.disconnect();this.busy=true;const serial=this.serial;this.state('Closing desktop access…');try{await this.api(this.base+'/'+encodeURIComponent(this.id),'DELETE');if(!this.dead&&serial===this.serial){this.id=null;this.key=crypto.randomUUID();this.state('Desktop access closed. Connect creates a new session.');}}finally{if(!this.dead&&serial===this.serial){this.busy=false;this.state(this.el('desktop-status').textContent);}}}
 dispose(){if(this.dead)return;this.disconnect();this.dead=true;for(const remove of this.listeners)remove();this.listeners=[];}
}
window.AgentsDesktopUI=DesktopUI;
