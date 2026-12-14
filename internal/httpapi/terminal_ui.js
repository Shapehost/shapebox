/* Terminal DOM adapter. Output is never persisted or inserted as HTML. */
(function(root){
 'use strict';
 class TerminalUI {
  constructor({element,api,project,machine,onDismiss}){
   this.el=element;this.dead=false;this.status='disconnected';this.hasSession=false;this.listeners=[];
   this.term=new root.Terminal({scrollback:1000,convertEol:false,fontSize:13,fontFamily:'ui-monospace, SFMono-Regular, Consolas, monospace',screenReaderMode:true,disableStdin:true,allowProposedApi:false,windowOptions:{},linkHandler:{activate(){},hover(){},leave(){}},theme:{background:'#111820',foreground:'#e8edf4',cursor:'#8be0c5'}});
   this.oscHandlers=[0,1,2,8,52].map(code=>this.term.parser.registerOscHandler(code,()=>true));
   this.fit=new root.FitAddon.FitAddon();this.term.loadAddon(this.fit);this.term.open(element('terminal-screen'));
   const route=(p,m,id)=>'/v1/projects/'+encodeURIComponent(p)+'/machines/'+encodeURIComponent(m)+'/terminals'+(id?'/'+encodeURIComponent(id):'');
   this.makeController=()=>new root.AgentsTerminalController({api:{waitRunning:async(p,m,current)=>{const deadline=Date.now()+90000;for(let i=0;i<45&&Date.now()<deadline;i++){if(!current())return false;const list=await api('/v1/projects/'+encodeURIComponent(p)+'/machines?id='+encodeURIComponent(m));if(!current())return false;const value=list.machines?.find(v=>v.id===m);if(value?.runtime_current===true&&value.desired_state==='running'&&value.observed_state==='running')return true;await new Promise(r=>root.setTimeout(r,2000));}throw Error('wake_pending');},create:(p,m,spec,key)=>api(route(p,m),'POST',{key,open_spec:spec}),ticket:(p,m,id)=>api(route(p,m,id)+'/tickets','POST',{mode:'control'}),socketURL:(p,m,id)=>(root.location.protocol==='https:'?'wss://':'ws://')+root.location.host+route(p,m,id)+'/attach'},socketFactory:(url,protocol)=>new root.WebSocket(url,protocol),render:{write:(bytes,done)=>{if(this.dead)return;this.term.write(bytes,()=>{if(!this.dead)done();});},gap:()=>{if(!this.dead){this.term.writeln('\r\n[Earlier output is no longer available.]');element('terminal-status').textContent='Output gap: earlier bytes are no longer retained.';}},state:info=>this.state(info)}});
   this.controller=this.makeController();
   this.bind('terminal-new',()=>{if(this.el('terminal-new').disabled)return;if(this.status==='closed'){this.controller.dispose();this.controller=this.makeController();this.hasSession=false;}this.term.reset();this.controller.connect({project,machine});});
   this.bind('terminal-reconnect',()=>this.controller.reconnect());
   this.bind('terminal-disconnect',()=>this.controller.disconnect());
   this.bind('terminal-close',()=>this.controller.close());
   this.bind('terminal-dismiss',()=>{this.dispose();element('terminal-panel').hidden=true;if(onDismiss)onDismiss();});
   this.input=this.term.onData(value=>{if(!this.dead&&this.status==='connected')this.controller.input(value);});
   this.resize=this.term.onResize(size=>{if(!this.dead&&!this.transitionFit&&this.status==='connected')this.controller.resize(size.rows,size.cols);});
   if(root.ResizeObserver){this.observer=new root.ResizeObserver(()=>this.fitNow());this.observer.observe(element('terminal-screen'));}
   this.fitNow();this.state({status:'disconnected'});
  }
  bind(id,fn){const target=this.el(id);const handler=()=>{if(this.dead)return;try{Promise.resolve(fn()).catch(()=>{if(!this.dead)this.state({status:'error'});});}catch{this.state({status:'error'});}};target.addEventListener('click',handler);this.listeners.push(()=>target.removeEventListener('click',handler));}
  fitNow(){if(!this.dead){try{this.fit.fit();}catch{/* hidden or not laid out yet */}}}
  state(info){if(this.dead)return;const wasConnected=this.status==='connected';this.status=info.status;this.hasSession=this.hasSession||!!info.terminalID;const messages={connecting:'Connecting securely…',connected:'Connected. Input goes to this machine.',disconnected:this.hasSession?'Disconnected. Reconnect before the idle timeout (60 seconds by default); shell availability will be checked.':'Choose New shell to begin.',closed:'The original shell has ended. Start a new shell explicitly if needed.',uncertain:'The last action has an uncertain outcome. Reconnect explicitly to recover this session.',error:'Terminal unavailable. Reconnect this session or dismiss the panel.'};this.el('terminal-status').textContent=(typeof info.message==='string'&&info.message.length>0?info.message.slice(0,512):messages[info.status])||'Terminal unavailable.';this.term.options.disableStdin=info.status!=='connected';this.el('terminal-new').textContent=info.creationPending&&!info.terminalID?'Retry same request':'New shell';this.el('terminal-new').disabled=info.status==='connecting'||(this.hasSession&&info.status!=='closed');this.el('terminal-reconnect').disabled=!this.hasSession||!['disconnected','uncertain','error'].includes(info.status);this.el('terminal-disconnect').disabled=!['connected','connecting','draining'].includes(info.status);this.el('terminal-close').disabled=info.status!=='connected';if(info.status==='connected'&&!wasConnected){this.transitionFit=true;try{this.fitNow();}finally{this.transitionFit=false;}this.controller.resize(this.term.rows,this.term.cols);this.term.focus();}}
  dispose(){if(this.dead)return;this.dead=true;this.controller.dispose();this.input?.dispose();this.resize?.dispose();this.observer?.disconnect();for(const handler of this.oscHandlers)handler.dispose();for(const remove of this.listeners)remove();this.listeners=[];this.term.dispose();this.el('terminal-screen').replaceChildren();}
 }
 root.AgentsTerminalUI=TerminalUI;
})(typeof window!=='undefined'?window:globalThis);
