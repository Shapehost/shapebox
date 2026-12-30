package httpapi

const page = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Shapebox</title><link rel="stylesheet" href="/app.css"><link rel="stylesheet" href="/vendor/xterm.css"><script src="/vendor/xterm.js" defer></script><script src="/vendor/addon-fit.js" defer></script><script src="/terminal-controller.js" defer></script><script src="/terminal-ui.js" defer></script><script type="module" src="/desktop-ui.js"></script><script type="module" src="/file-stream-ui.js"></script><script type="module" src="/android-ui.js"></script><script type="module" src="/preview-ui.js"></script><script type="module" src="/account-ui.js"></script><script type="module" src="/idle-ui.js"></script><script src="/app.js" defer></script></head><body><header><a href="/" class="brand">Shapebox</a><span>Private infrastructure</span></header><main><section id="welcome"><p class="eyebrow">CONTROL PLANE</p><h1 id="title">Sign in to your workspace</h1><p id="intro">Manage access to your projects.</p></section><section class="panel"><form id="auth-form"><label id="token-field" hidden>Bootstrap token<input id="token" name="token" type="password" autocomplete="off"></label><label>Email<input id="email" name="email" type="email" autocomplete="username" required maxlength="254"></label><label>Password<input id="password" name="password" type="password" autocomplete="current-password" required maxlength="1024"></label><label id="project-field" hidden>First project<input id="project" name="project" maxlength="100" value="My project"></label><button id="submit" type="submit">Sign in</button><button id="oidc-login" type="button" class="secondary" hidden>Sign in with your organization</button></form><div id="workspace" hidden><div class="workspace-heading"><h2>Your projects</h2><button id="logout" type="button" class="secondary">Sign out</button></div><p id="identity"></p><details><summary>Change password</summary><form id="account-password-form"><label>Current password<input id="account-current" type="password" autocomplete="current-password" required maxlength="1024"></label><label>New password<input id="account-new" type="password" autocomplete="new-password" required maxlength="1024"></label><label>Confirm new password<input id="account-confirm" type="password" autocomplete="new-password" required maxlength="1024"></label><button id="account-change" type="submit">Change password and sign out all sessions</button><p id="account-status" role="status"></p></form></details><ul id="projects"></ul><label>Selected project<select id="project-select"><option value="">Choose a project</option></select></label><section id="machine-area" hidden><div class="workspace-heading"><h2>Machines</h2><button id="refresh-machines" class="secondary" type="button">Refresh</button></div><label>Machine template<select id="machine-template"></select></label><pre id="template-info"></pre><button id="create-machine" type="button">Create machine</button><button id="retry-machine" type="button" hidden>Retry same request</button><p id="machine-message" role="status" aria-live="polite"></p><pre id="machine-operation" role="status" aria-live="polite"></pre><div class="terminal-controls"><label>Show machines<select id="machine-view"><option value="active">Active and pending</option><option value="history">Deleted</option></select></label><button id="machine-previous" type="button" class="secondary" disabled>Previous page</button><button id="machine-next" type="button" class="secondary" disabled>Next page</button><span id="machine-page" role="status"></span></div><ul id="machine-list"></ul><section id="preview-panel" hidden><h3>Private web preview</h3><p>Open a declared web application on this machine.</p><label>Port<input id="preview-port" type="number" min="1" max="65535" value="8080"></label><button id="preview-prepare" type="button">Prepare preview</button><button id="preview-refresh" type="button">Refresh status</button><button id="preview-revoke" type="button">Revoke preview</button><button id="preview-dismiss" type="button">Dismiss</button><p id="preview-status" role="status"></p><form id="preview-open-form" method="post" target="_blank" rel="noopener"><input id="preview-ticket" type="hidden" name="token"><button id="preview-open" type="submit" disabled>Open preview</button></form></section><section id="file-transfer-panel" hidden aria-labelledby="file-transfer-title"><div class="workspace-heading"><h3 id="file-transfer-title">Workspace files</h3><button id="file-transfer-dismiss" type="button" class="secondary">Dismiss panel</button></div><p id="file-transfer-target"></p><p class="muted">Upload a new file or download one file from /data/workspace. Maximum 64 MiB. Downloads are verified in browser memory before you save. Existing guest filenames are never overwritten.</p><label>Workspace filename<input id="file-transfer-name" maxlength="128" autocomplete="off" spellcheck="false"></label><label>File to upload<input id="file-transfer-input" type="file"></label><div class="terminal-controls"><button id="file-transfer-upload" type="button">Upload new file</button><button id="file-transfer-download" type="button">Download file</button><button id="file-transfer-save" type="button" disabled>Save verified file</button><button id="file-transfer-cancel" type="button" disabled>Cancel and release</button><button id="file-transfer-status-check" type="button" class="secondary" disabled>Check status</button><button id="file-transfer-retry" type="button" class="secondary" disabled>Retry same transfer</button></div><p id="file-transfer-status" role="status" aria-live="polite"></p><p id="file-transfer-progress" aria-live="polite"></p><p id="file-transfer-id" class="muted"></p><p class="muted">Keep this panel open for exact retry. Dismissing or changing project closes the local stream; it does not undo a committed upload. Use Cancel and release before leaving an unfinished transfer.</p></section><section id="desktop-panel" hidden aria-labelledby="desktop-title"><div class="workspace-heading"><h3 id="desktop-title">Desktop</h3><button id="desktop-dismiss" type="button" class="secondary">Dismiss panel</button></div><p id="desktop-target"></p><div class="terminal-controls"><label id="desktop-orientation-label" hidden>Viewing orientation<select id="desktop-orientation"><option value="portrait">Portrait</option><option value="landscape">Landscape</option></select></label><button id="desktop-connect" type="button">Connect / reconnect</button><button id="desktop-disconnect" type="button" disabled>Disconnect</button><button id="desktop-close" type="button" disabled>Close access</button><button id="desktop-screenshot" type="button" disabled>Download native screenshot</button></div><p id="desktop-status" role="status" aria-live="polite"></p><p class="muted">Clipboard and file transfer are disabled. Inactive connections close after about a minute. Disconnect keeps the guest desktop running. Close access revokes this desktop session.</p><div id="desktop-screen" aria-label="Machine desktop"></div></section><section id="terminal-panel" hidden aria-labelledby="terminal-title"><div class="workspace-heading"><h3 id="terminal-title">Terminal</h3><button id="terminal-dismiss" type="button" class="secondary">Dismiss panel</button></div><p id="terminal-target" class="muted"></p><div class="terminal-controls"><button id="terminal-new" type="button">New shell</button><button id="terminal-reconnect" type="button" class="secondary" disabled>Reconnect</button><button id="terminal-disconnect" type="button" class="secondary" disabled>Disconnect</button><button id="terminal-close" type="button" class="secondary" disabled>Close shell</button></div><p id="terminal-status" role="status" aria-live="polite">Choose New shell to begin.</p><p class="muted terminal-hint">Disconnect stops polling; the default shell idle timeout is 60 seconds without guest activity. Reconnect does not create a replacement shell. Close shell ends the session. Terminal output stays in this page.</p><div id="terminal-screen" aria-label="Interactive machine terminal"></div></section></section><section id="recovery-area" hidden aria-labelledby="recovery-title"><div class="workspace-heading"><h2 id="recovery-title">Snapshots and recovery</h2><button id="refresh-recovery" type="button" class="secondary">Refresh recovery</button></div><p>Retention is manual; no automatic expiry. Deleting a local snapshot leaves its publications and their remote reservations in place. Reservations are current MiB holds, not measured object sizes. Off-host durability is not qualified. Live capture is unavailable.</p><p id="recovery-message" role="status" aria-live="polite"></p><button id="retry-recovery" type="button" hidden>Retry same recovery request</button><ul id="recovery-list"></ul><div id="recovery-pages" class="workspace-heading" role="group" aria-label="Import history" hidden><span id="recovery-window" aria-live="polite"></span><button id="recovery-latest" type="button" class="secondary" disabled>Latest</button><button id="recovery-older" type="button" class="secondary" disabled>Older</button></div></section><section id="admin-memberships" hidden aria-labelledby="membership-title"><div class="workspace-heading"><h2 id="membership-title">Project memberships</h2><button id="membership-open" type="button" class="secondary">Manage memberships</button></div><div id="membership-editor" hidden><p class="muted">Manage project access for existing accounts. Platform administrator privileges are separate.</p><div class="terminal-controls"><button type="button" class="secondary" id="membership-refresh">Refresh inventory</button><button type="button" class="secondary" id="membership-close">Close editor</button></div><label for="membership-project">Project to manage</label><select id="membership-project" disabled></select><ul id="membership-members" aria-label="Current project members"></ul><label for="membership-user">Account</label><select id="membership-user" disabled></select><label for="membership-role">Project role</label><select id="membership-role" disabled><option value="viewer">Viewer</option><option value="operator">Operator</option><option value="admin">Admin</option><option value="owner">Owner</option></select><p class="muted" id="membership-guidance"></p><div class="terminal-controls"><button type="button" id="membership-save" disabled>Review role</button><button type="button" class="secondary" id="membership-remove" disabled>Review removal</button></div><div id="membership-confirmation" hidden><p id="membership-description"></p><div class="terminal-controls"><button id="membership-cancel" type="button" class="secondary">Cancel</button><button type="button" id="membership-confirm">Confirm change</button></div></div><p id="membership-status" role="status"></p></div></section><section id="admin-nodes" hidden aria-labelledby="hosts-title"><div class="workspace-heading"><h2 id="hosts-title">Hosts</h2><button id="refresh-nodes" type="button" class="secondary">Refresh hosts</button></div><p class="muted">Hosts must pass runtime qualification and have configured capacity before they can accept machines.</p><p id="nodes-message" role="status" aria-live="polite"></p><ul id="nodes"></ul><h3>Enroll a host</h3><form id="ticket-form"><label>Pool<input id="ticket-pool" required maxlength="128" value="lab"></label><label>Ticket lifetime (seconds)<input id="ticket-ttl" type="number" required min="60" max="3600" step="1" value="900"></label><button id="create-ticket" type="submit">Create enrollment ticket</button></form><div id="ticket-result" hidden><p id="ticket-summary"></p><label id="ticket-secret-label" hidden>One-time enrollment token<input id="ticket-secret" readonly autocomplete="off" spellcheck="false"></label><p>Keep this token private. It is shown only in this response and cannot be recovered. Existing tickets remain valid until consumed, expired or cancelled with shapebox user enrollment-ticket-cancel.</p><button id="dismiss-ticket" type="button" class="secondary">Dismiss ticket</button></div><button id="new-ticket" type="button" class="secondary" hidden>Start a new ticket request</button><section id="revoke-confirmation" hidden aria-labelledby="revoke-title"><h3 id="revoke-title">Revoke host access?</h3><p id="revoke-description"></p><p>This rejects node credentials and heartbeats. It does not stop workloads.</p><button id="confirm-revoke" type="button">Confirm revoke</button> <button id="cancel-revoke" type="button" class="secondary">Cancel</button></section></section></div><p id="message" role="status" aria-live="polite"></p></section><p class="footnote">Access is limited to projects you belong to.</p></main></body></html>`

const styles = `#desktop-screen{height:600px;max-height:75vh;background:#111820;overflow:hidden}:root{color-scheme:dark;font-family:system-ui,-apple-system,sans-serif;color:#e8edf4;background:#111820}*{box-sizing:border-box}body{margin:0}header{padding:25px 5vw;border-bottom:1px solid #2d3846;display:flex;justify-content:space-between;align-items:center;color:#9baabd;font-size:13px}.brand{color:#e8edf4;text-decoration:none;font-size:20px;font-weight:700;letter-spacing:-.5px}main{max-width:900px;margin:70px auto;padding:0 24px}.eyebrow{font-size:11px;letter-spacing:2px;color:#7ed9bc}h1{font-size:34px;line-height:1.15;letter-spacing:-1px;margin:16px 0}#intro,.footnote,#identity{color:#9baabd;line-height:1.6}.panel{background:#1a2430;border:1px solid #334151;border-radius:14px;padding:28px;margin-top:28px}label{display:block;font-size:14px;font-weight:600;margin-bottom:20px}input{display:block;width:100%;margin-top:9px;padding:13px;border:1px solid #4a5b70;border-radius:7px;background:#111820;color:#fff;font:inherit}input:focus{outline:2px solid #7ed9bc;outline-offset:2px}button{background:#8be0c5;color:#10251f;border:0;border-radius:7px;padding:13px 20px;font:600 14px system-ui;cursor:pointer}button:disabled{opacity:.5;cursor:wait}#submit{width:100%}.secondary{background:transparent;border:1px solid #506176;color:#d4deea;padding:9px 13px}.workspace-heading{display:flex;align-items:center;justify-content:space-between;gap:15px}h2{font-size:20px;margin:0}ul{list-style:none;padding:0}li{padding:16px 0;border-top:1px solid #334151}li strong{display:block;font-size:17px}li span{font-size:13px;color:#9baabd}#message{color:#f0c987;line-height:1.5;margin-bottom:0}.footnote{font-size:12px}.muted,dt{color:#9baabd}#admin-memberships{overflow-wrap:anywhere;min-width:0}#admin-memberships select{min-width:0;max-width:100%}#membership-members{max-height:18rem;overflow:auto}#admin-memberships,#admin-nodes{border-top:1px solid #334151;margin-top:28px;padding-top:28px}#nodes li{overflow-wrap:anywhere}dl{display:grid;grid-template-columns:minmax(110px,1fr) 2fr;gap:8px;font-size:14px}dd{margin:0}pre{white-space:pre-wrap;overflow-wrap:anywhere;font-size:12px;max-height:240px;overflow:auto}details{margin:16px 0}summary{cursor:pointer}#ticket-result,#revoke-confirmation{border:1px solid #506176;padding:18px;margin:18px 0;border-radius:8px}button:focus-visible,summary:focus-visible{outline:2px solid #7ed9bc;outline-offset:3px}select{display:block;width:100%;max-width:100%;margin-top:9px;padding:12px;background:#111820;color:#fff;border:1px solid #4a5b70;border-radius:7px}#machine-area{margin-top:28px;border-top:1px solid #334151;padding-top:24px}#machine-list button{margin:5px 6px 5px 0}#recovery-message,#recovery-list li,#recovery-list strong,#machine-list li,#machine-list strong{min-width:0;overflow-wrap:anywhere}#recovery-list dl,#machine-list dl{grid-template-columns:minmax(0,1fr) minmax(0,2fr)}dd{overflow-wrap:anywhere;min-width:0}#machine-message{line-height:1.5;color:#f0c987}.workspace-heading{flex-wrap:wrap}#file-transfer-panel{border:1px solid #506176;border-radius:10px;margin-top:24px;padding:16px;min-width:0}#file-transfer-target,#file-transfer-id,#file-transfer-status{overflow-wrap:anywhere}#file-transfer-input{max-width:100%;min-width:0}#file-transfer-panel .terminal-controls{margin-top:16px}#terminal-panel{border:1px solid #506176;border-radius:10px;margin-top:24px;padding:16px;min-width:0}.terminal-controls{display:flex;flex-wrap:wrap;gap:8px}#terminal-target{overflow-wrap:anywhere}#terminal-screen{height:340px;min-width:0;background:#111820;overflow:hidden;padding:8px;border-radius:6px}.terminal-hint{font-size:12px;line-height:1.5}#terminal-status{min-height:1.5em;color:#f0c987}@media(max-width:500px){#terminal-panel{padding:10px}#terminal-screen{height:300px}.terminal-controls button{flex:1 1 40%;padding:10px}}[hidden]{display:none!important}@media(max-width:500px){header span{display:none}main{margin-top:42px}.panel{padding:22px}h1{font-size:29px}}`

const script = `'use strict';
const el = id => document.getElementById(id);
let csrf = '';
let accountPassword=null,membershipEditor=null,membershipActor='';
function accountSignOut(note){clearAdmin();clearMachines();terminalEnabled=desktopEnabled=fileStreamEnabled=previewEnabled=false;csrf='';el('projects').replaceChildren();el('project-select').replaceChildren();el('identity').textContent='';showSignIn();el('password').value='';el('token').value='';el('message').textContent=note;history.replaceState(null,'','/login');}
function accountInit(){
 if(!membershipEditor&&window.AgentsMembershipUI){
  membershipEditor=new window.AgentsMembershipUI({element:el,request:api,textNode,refreshAccess:refreshPersonalAccess});
  if(membershipActor)membershipEditor.enable(membershipActor);
 }
 if(!accountPassword&&window.AgentsAccountPasswordUI)accountPassword=new window.AgentsAccountPasswordUI({element:el,request:api,signedOut:accountSignOut});}
window.addEventListener('load',accountInit);
let terminalEnabled=false,desktopEnabled=false,fileStreamEnabled=false,previewEnabled=false;
let previewPanel=null,previewTarget=null;
let admin = false, epoch = 0, ticketRequest = null, revokeID = null, ticketGeneration = 0;
let setup = location.pathname === '/setup';
const oidcButton = el('oidc-login');
if(location.hash==='#oidc-error'){history.replaceState(null,'','/login');el('message').textContent='Organization sign-in failed or expired. Try again, or use local sign-in.';}
function loadSignInOptions(){fetch('/v1/oidc/config',{credentials:'same-origin',cache:'no-store'}).then(r=>r.ok?r.json():{}).then(c=>{oidcButton.hidden=c.enabled!==true;}).catch(()=>{});}
if(!setup)loadSignInOptions();
function finishSetup(){
 if(!setup)return;
 setup=false;
 for(const name of ['token','project']){
  el(name+'-field').hidden=true;
  el(name).required=false;
  el(name).value='';
 }
 el('password').value='';el('password').autocomplete='current-password';
 el('submit').textContent='Sign in';
 history.replaceState(null,'','/');
 loadSignInOptions();
}
function showSignIn(){
 el('workspace').hidden=true;el('auth-form').hidden=false;
 if(!setup){el('title').textContent='Sign in to your workspace';el('intro').textContent='Manage access to your projects.';}
}
oidcButton.addEventListener('click',async()=>{oidcButton.disabled=true;el('password').value='';try{const r=await fetch('/v1/oidc/start',{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json'},body:'{}'});if(!r.ok)throw new Error('unavailable');const data=await r.json();const target=new URL(data.authorization_url);if(target.protocol!=='https:')throw new Error('invalid');location.assign(target.href);}catch(_){el('message').textContent='Organization sign-in is unavailable. Try again, or use local sign-in.';oidcButton.disabled=false;}});

async function api(path, method = 'GET', body) {
 const requestEpoch=epoch,requestProjectEpoch=projectEpoch;
 const headers = {};
 if (method !== 'GET') { headers['Content-Type']='application/json'; if(csrf) headers['X-CSRF-Token']=csrf; }
 const controller=new AbortController(), timeout=setTimeout(()=>controller.abort(),15000);
 try{const response=await fetch(path,{method,headers,signal:controller.signal,credentials:'same-origin',cache:'no-store',body:body===undefined?undefined:JSON.stringify(body)});
 if(path!=='/v1/account/password'&&(response.status===401||response.status===403)&&requestEpoch===epoch&&(requestProjectEpoch===projectEpoch||path.startsWith('/v1/admin/'))){if(response.status===401||!path.startsWith('/v1/projects/'))clearAdmin();clearMachines();el('projects').replaceChildren();el('project-select').replaceChildren();if(response.status===401){terminalEnabled=false;fileStreamEnabled=false;previewEnabled=false;csrf='';el('identity').textContent='';showSignIn();}else if(path.startsWith('/v1/projects/')){el('message').textContent='Project access was denied. Project data has been cleared. Sign in again to refresh your memberships.';}}
 const value = response.status===204 ? {} : await response.json();
 if(!response.ok) {const error=new Error(value.error||'request_failed');error.status=response.status;if(typeof value.reason==='string')error.reason=value.reason;error.retryAfter=response.headers?.get?.('Retry-After')??null;throw error;}
 return value;
 }finally{clearTimeout(timeout);}
}
function message(error) {
 if(error.status===403&&error.message==='unauthorized'){el('message').textContent='Administrator access is no longer available. Host data has been cleared.';return;}
 const messages={unauthorized:'The email or password was not accepted. Please sign in again.',bootstrap_unavailable:'Bootstrap is unavailable or has already been completed.',invalid_request:'Check the supplied values and try again.',try_later:'Too many requests. Wait a moment and try again.',temporarily_unavailable:'The service is temporarily unavailable. Please try again.',invalid_csrf:'Your session changed. Reload the page and try again.'};
 el('message').textContent=messages[error.message]||'The request could not be completed.';
}
async function workspace(session) {
 finishSetup();accountInit();
 clearAdmin();clearMachines();terminalEnabled=session.terminal_relay_enabled===true;desktopEnabled=session.desktop_relay_enabled===true;fileStreamEnabled=session.file_stream_enabled===true;previewEnabled=session.preview_enabled===true;const sessionEpoch=epoch;admin=session.user.platform_admin===true;csrf=session.csrf;el('auth-form').hidden=true;el('workspace').hidden=false;
 el('title').textContent='Your workspace';el('intro').textContent='Project access for your account.';
 el('identity').textContent=session.user.email;el('message').textContent='';
 await loadPersonalProjects(sessionEpoch);
 if(admin&&sessionEpoch===epoch){
  membershipActor=session.user.id;
  membershipEditor?.enable(membershipActor);
  el('admin-nodes').hidden=false;await refreshNodes();
 }
}
async function refreshPersonalAccess(){
 const current=epoch;
 clearMachines();el('projects').replaceChildren();el('project-select').replaceChildren();el('message').textContent='';
 try{await loadPersonalProjects(current);}catch{if(current===epoch)el('message').textContent='Reload the dashboard to refresh your project access.';}
}
async function loadPersonalProjects(sessionEpoch){
 const data=await api('/v1/projects');if(sessionEpoch!==epoch)return;el('projects').replaceChildren();el('project-select').replaceChildren();const placeholder=textNode('option','Choose a project');placeholder.value='';el('project-select').append(placeholder);
 for(const project of data.projects||[]){const item=document.createElement('li');const name=document.createElement('strong');name.textContent=project.name;const role=document.createElement('span');role.textContent=project.role||'Member';item.append(name,role);el('projects').append(item);const option=textNode('option',project.name);option.value=project.id;el('project-select').append(option);}
 if(!data.projects?.length)el('message').textContent='No project memberships are available for this account.';
}
if(setup){el('title').textContent='Set up Shapebox';el('intro').textContent='Create the first administrator and project using your one-time bootstrap token.';el('token-field').hidden=false;el('project-field').hidden=false;el('token').required=true;el('project').required=true;el('password').autocomplete='new-password';el('submit').textContent='Create workspace';}
el('auth-form').addEventListener('submit',async event=>{event.preventDefault();el('submit').disabled=true;el('message').textContent='';const body={email:el('email').value,password:el('password').value};if(setup){body.token=el('token').value;body.project=el('project').value;}try{const session=await api(setup?'/v1/bootstrap':'/v1/login','POST',body);el('password').value='';el('token').value='';if(!setup)history.replaceState(null,'','/');await workspace(session);}catch(error){message(error);}finally{el('submit').disabled=false;}});
el('logout').addEventListener('click',async()=>{terminalEnabled=false;fileStreamEnabled=false;previewEnabled=false;clearAdmin();clearMachines();el('projects').replaceChildren();el('project-select').replaceChildren();el('workspace').hidden=true;try{await api('/v1/logout','POST',{});location.assign('/login');}catch(error){message(error);}});

function dismissTicket(){ticketGeneration++;el('ticket-secret').value='';el('ticket-secret-label').hidden=true;el('ticket-result').hidden=true;el('ticket-summary').textContent='';}
function clearAdmin(){accountPassword?.reset();membershipActor='';membershipEditor?.reset();admin=false;epoch++;ticketRequest=null;revokeID=null;dismissTicket();el('admin-nodes').hidden=true;el('nodes').replaceChildren();el('nodes-message').textContent='';el('revoke-description').textContent='';el('revoke-confirmation').hidden=true;el('new-ticket').hidden=true;el('ticket-pool').disabled=false;el('ticket-ttl').disabled=false;el('create-ticket').disabled=false;}
function dateText(value){if(!value)return 'Not reported';const d=new Date(value);return Number.isNaN(d.getTime())?'Unknown':d.toLocaleString();}
function textNode(tag,text){const n=document.createElement(tag);n.textContent=text;return n;}
let nodeRefresh=0;
async function refreshNodes(){
 if(!admin)return;
 const current=epoch,refresh=++nodeRefresh;
 el('refresh-nodes').disabled=true;
 el('nodes').replaceChildren();el('nodes-message').textContent='Refreshing host inventory…';
 revokeID=null;el('revoke-confirmation').hidden=true;el('revoke-description').textContent='';
 try{
 const data={nodes:[]};let after='';
 for(let page=0;page<200;page++){
  const part=await api('/v1/nodes?limit=500'+(after?'&after='+encodeURIComponent(after):''));
  if(!admin||current!==epoch||refresh!==nodeRefresh)return;
  if(!Array.isArray(part.nodes)||part.nodes.length>500)throw new Error('invalid_inventory');
  let last=after;
  for(const node of part.nodes){
   if(typeof node?.id!=='string'||!/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,127}$/.test(node.id)||node.id<=last)throw new Error('invalid_inventory');
   last=node.id;data.nodes.push(node);
  }
  const next=part.next_after;
  if(next===undefined||next==='')break;
  if(!part.nodes.length||next!==last||page===199)throw new Error('incomplete_inventory');
  after=next;
 }
 for(const node of data.nodes||[]){const item=document.createElement('li');item.append(textNode('strong',node.id));const fields=document.createElement('dl');
 const state=node.state==='Revoked'?'Revoked — access revoked':node.state==='Ready'?'Ready — Linux microVM checks passed':node.state+' — runtime validation pending';
 for(const [label,value] of [['Pool',node.pool],['State',state],['Last heartbeat',dateText(node.last_heartbeat)],['Sequence',String(node.sequence)],['Certificate expiry',dateText(node.certificate_expires_at)+(new Date(node.certificate_expires_at)<new Date()?' (expired)':'')]])fields.append(textNode('dt',label),textNode('dd',value));item.append(fields);
 const details=document.createElement('details');details.append(textNode('summary','Agent-reported capabilities (not verified)'),textNode('pre',JSON.stringify(node.capabilities,null,2)));item.append(details);
 if(node.state!=='Revoked'){const button=textNode('button','Revoke host access');button.type='button';button.className='secondary';button.setAttribute('aria-label','Revoke host '+node.id);button.addEventListener('click',()=>{revokeID=node.id;el('revoke-description').textContent='Host '+node.id+' in pool '+node.pool;el('revoke-confirmation').hidden=false;el('cancel-revoke').focus();});item.append(button);}el('nodes').append(item);}
 el('nodes-message').textContent=data.nodes?.length?'Inventory refreshed.':'No hosts have enrolled.';
 }catch(error){
  if(refresh!==nodeRefresh)return;
  if(admin&&current===epoch){
   el('nodes').replaceChildren();el('nodes-message').textContent='Host inventory unavailable. Refresh hosts to try again.';
  }else if(!admin&&error.status===403)message(error);
 }finally{if(refresh===nodeRefresh)el('refresh-nodes').disabled=false;}
}
el('refresh-nodes').addEventListener('click',refreshNodes);
el('dismiss-ticket').addEventListener('click',dismissTicket);
el('new-ticket').addEventListener('click',()=>{dismissTicket();ticketRequest=null;el('ticket-pool').disabled=false;el('ticket-ttl').disabled=false;el('create-ticket').disabled=false;el('create-ticket').textContent='Create enrollment ticket';el('new-ticket').hidden=true;});
el('ticket-form').addEventListener('submit',async event=>{
 event.preventDefault();if(!admin)return;const current=epoch;
 if(!ticketRequest)ticketRequest={pool:el('ticket-pool').value,key:crypto.randomUUID(),ttl_seconds:Number(el('ticket-ttl').value)};
 el('ticket-pool').disabled=true;el('ticket-ttl').disabled=true;el('create-ticket').disabled=true;dismissTicket();const generation=ticketGeneration;
 try{const data=await api('/v1/node-enrollments','POST',ticketRequest);if(!admin||current!==epoch||generation!==ticketGeneration)return;
 el('ticket-summary').textContent='Ticket '+data.id+' for pool '+data.pool+' expires '+dateText(data.expires_at)+'. '+(data.token_available?'Save the token privately before dismissing.':'This ticket already exists. Its secret cannot be recovered.');
 el('ticket-secret').value=data.token_available?data.token:'';el('ticket-secret-label').hidden=!data.token_available;el('ticket-result').hidden=false;el('new-ticket').hidden=false;
 }catch(error){if(admin&&current===epoch&&generation===ticketGeneration){message(error);el('nodes-message').textContent='The request may have reached the server. Retry uses the same ticket request; it will not create a duplicate.';el('create-ticket').textContent='Retry ticket request';el('create-ticket').disabled=false;el('new-ticket').hidden=false;}}
});
el('cancel-revoke').addEventListener('click',()=>{revokeID=null;el('revoke-confirmation').hidden=true;el('revoke-description').textContent='';});
el('confirm-revoke').addEventListener('click',async()=>{if(!admin||!revokeID)return;const id=revokeID,current=epoch;el('confirm-revoke').disabled=true;try{await api('/v1/nodes/'+encodeURIComponent(id)+'/revoke','POST',{});if(!admin||current!==epoch)return;revokeID=null;el('revoke-confirmation').hidden=true;await refreshNodes();}catch(error){message(error);}finally{el('confirm-revoke').disabled=false;}});
window.addEventListener('pagehide',clearAdmin);
let recoveryData=null,recoveryRequest=null,recoveryBusy=false,recoverySerial=0,recoveryEpoch=0,restoreBefore='';
function recoveryPages(){
 const older=recoveryData?.next_restore_before;
 const locked=!canManage||recoveryBusy||!!recoveryRequest;
 el('recovery-pages').hidden=!restoreBefore&&!older;
 el('recovery-window').textContent=restoreBefore?'Older imports':'Latest imports';
 el('recovery-latest').disabled=locked||!restoreBefore;
 el('recovery-older').disabled=locked||!older;
}
function clearRecovery(){recoveryEpoch++;recoverySerial++;recoveryData=null;recoveryRequest=null;recoveryBusy=false;restoreBefore='';recoveryPages();el('recovery-area').hidden=true;el('recovery-list').replaceChildren();el('recovery-message').textContent='';el('retry-recovery').hidden=true;el('refresh-recovery').disabled=false;}
function recoveryState(value){return value==='released'?'Verified; source export released':value;}
function validTombstoneID(value){return typeof value==='string'&&/^[0-9a-f]{32}$/.test(value);}
function renderRecovery(){recoveryPages();el('recovery-list').replaceChildren();el('retry-recovery').hidden=!recoveryRequest;el('retry-recovery').disabled=recoveryBusy;el('refresh-recovery').disabled=recoveryBusy;machineControls();if(!recoveryData)return;
 const base='/v1/projects/'+encodeURIComponent(projectID);
 function row(title,fields,actions,paths,tombstoneID){const item=textNode('li','');item.append(textNode('strong',title));const dl=document.createElement('dl');for(const [key,value] of fields)dl.append(textNode('dt',key),textNode('dd',String(value)));item.append(dl);for(const [action,path] of Object.entries(paths)){const eligibility=actions?.[action];const button=textNode('button',action==='abort'?'Abort import':action==='delete-revoke'?'Undo delete':action[0].toUpperCase()+action.slice(1));button.type='button';button.className='secondary';button.disabled=!canManage||!eligibility?.eligible||!!recoveryRequest||recoveryBusy;button.addEventListener('click',()=>beginRecovery(action,path,eligibility,tombstoneID));item.append(button,textNode('p',eligibility?.reason||'Action unavailable.'));}el('recovery-list').append(item);}
 for(const s of recoveryData.snapshots||[]){
  const path=base+'/snapshots/'+encodeURIComponent(s.snapshot.id);
  const root=s.snapshot.manifest?.root?.bytes,data=s.snapshot.manifest?.data?.bytes;
  const sizes=!s.manifest_invalid&&Number.isSafeInteger(root)&&root>0&&Number.isSafeInteger(data)&&data>0
   ?'Root '+root+' bytes, data '+data+' bytes':'Unavailable';
  row('Snapshot '+s.snapshot.id,[['State',s.snapshot.state],['Source machine',s.snapshot.source_machine_id||'Unavailable'],['Captured disk sizes',sizes],['Consistency',s.consistency],['Historical durability',s.durability],['Local available',s.local_available?'Yes':'No'],['Current local reservation',s.local_reserved_mib+' MiB'],['Restore references',s.restore_references],['Transfer references',s.transfer_references],['Fork disclosure',templateFork(s.snapshot.template_id)]],s.actions,{restore:path+'/restore',delete:path+'/delete',publish:path+'/publications'});}
 for(const p of recoveryData.publications||[]){const path=base+'/publications/'+encodeURIComponent(p.publication.id);const source=(recoveryData.snapshots||[]).find(v=>v?.snapshot?.id===p.publication.snapshot_id);
  const fields=[['State',recoveryState(p.publication.state)],['Source snapshot',p.publication.snapshot_id||'Unavailable'],['Storage',p.storage_label],['Off-host durability','Not qualified'],['Current remote reservation',p.remote_reserved_mib+' MiB'],['Current staging reservation',p.staging_reserved_mib+' MiB'],['Source reference held',p.source_reference_held?'Yes':'No'],['Restore references',p.restore_references],['Retention',p.retention||'Retained'],['Fork disclosure',templateFork(source?.snapshot?.template_id)]];
  const pub=p.publication;
  const tombstoneID=p.retention==='tombstoned'?p.tombstone_operation_id:undefined;
  const undo=p.actions?.['delete-revoke'];
  const actions=undo?.eligible&&!validTombstoneID(tombstoneID)
   ?{...p.actions,'delete-revoke':{eligible:false,reason:'Refresh recovery to identify the current deletion before undoing it.'}}
   :p.actions;
  if(pub.state==='canceling'){
   const refusal=pub.cancellation_refusal;
   if(refusal&&pub.id&&pub.node_id&&pub.cancel_operation_id&&refusal.publication_id===pub.id&&
      refusal.node_id===pub.node_id&&refusal.cancel_operation_id===pub.cancel_operation_id){
    fields.push(['Cancellation refusal',refusal.reason],['Journal records',refusal.journal_records],['Refusals',refusal.refusals],
     ['First refusal',dateText(refusal.first_refused_at)],['Last refusal',dateText(refusal.last_refused_at)],
     ['Cancellation status',refusal.reason==='node_journal_full'?'The node journal is full. Holds remain. Ask an operator to check the publication journal, then refresh recovery.':'The node refused cancellation. Holds remain. Ask an operator to check the publication.']);
   }else{
    fields.push(['Cancellation status','Waiting for the node to release the export. Refresh recovery to check the remaining holds.']);
   }
  }
  if(p.retention==='tombstoned'){
   const revoke=actions?.['delete-revoke'];
   fields.push(['Next step',revoke?.eligible
    ?'Choose Undo delete before collection starts to keep this publication and its remote reservation. Otherwise refresh recovery after collection to verify 0 MiB.'
    :revoke?.reason||'Deletion is pending. Refresh recovery after collection to check the remote reservation.']);
  }else if(p.retention==='collecting'){
   fields.push(['Next step','Collection has started. Deletion can no longer be undone. Refresh recovery after collection to verify the remote reservation reaches 0 MiB.']);
  }else if(!p.retention&&pub.state==='canceled_dispatched'&&p.remote_reserved_mib>0){
   fields.push(['Next step',p.actions?.delete?.eligible===true
    ?'The export stopped. To release the remaining remote reservation, choose Delete on this publication. Refresh recovery after collection to verify 0 MiB.'
    :p.actions?.delete?.reason||'The remote reservation remains. Ask an operator to check this publication.']);
  }
  row('Publication '+pub.id,fields,actions,{restore:path+'/restore',cancel:path+'/cancel',delete:path+'/delete','delete-revoke':path+'/delete-revoke'},tombstoneID);}
 for(const r of recoveryData.restores||[]){
  const fields=[['State',r.state],['Publication',r.publication_id],['Operation',r.operation_id],['Current staging reservation',r.staging_reserved_mib+' MiB'],['Reference held',r.reference_held?'Yes':'No']];
  if(r.failure){
   fields.push(['Last import failure',r.failure.last_class],['Failures counted toward automatic abort',r.failure.terminal_failures]);
   if(r.failure.terminal)fields.push(['Terminal failure',r.failure.terminal_class]);
  }
  row('Import into '+r.machine_id,fields,r.actions,{abort:base+'/machines/'+encodeURIComponent(r.machine_id)+'/publication-restore-abort'});
 }
 if(!el('recovery-list').children.length)el('recovery-list').append(textNode('li',restoreBefore?'No older imports.':'No snapshots, publications or imports in this project.'));
}
function validRecoveryView(data,project,before=''){
 return data?.project_id===project&&Array.isArray(data.snapshots)&&Array.isArray(data.publications)&&Array.isArray(data.restores)&&data.restores.length<=1024&&
  data.snapshots.every(row=>row?.snapshot?.project_id===project&&validAdmissionID(row.snapshot.id))&&
  data.publications.every(row=>row?.publication?.project_id===project&&validAdmissionID(row.publication.id))&&
  data.restores.every(row=>validAdmissionID(row?.machine_id)&&validAdmissionID(row.operation_id)&&row.operation_id!==before&&validAdmissionID(row.publication_id))&&
  (data.next_restore_before===undefined||data.next_restore_before===''||
   (typeof data.next_restore_before==='string'&&/^[0-9a-f]{32}$/.test(data.next_restore_before)&&data.next_restore_before===data.restores[0]?.operation_id));
}
async function refreshRecovery(before=restoreBefore){
 const id=projectID,g=projectEpoch,serial=++recoverySerial;
 if(!id)return;
 if(!canManage){clearRecovery();return;}
 el('recovery-area').hidden=false;
 const query='?restore_page=1'+(before?'&restore_before='+encodeURIComponent(before):'');
 try{
  const data=await api('/v1/projects/'+encodeURIComponent(id)+'/snapshot-recovery'+query);
  if(!machineCurrent(g,id)||serial!==recoverySerial)return;
  if(!validRecoveryView(data,id,before))throw Error('The server returned an invalid project recovery view.');
  // Only the winning response changes the cursor used by refresh and action readback.
  restoreBefore=before;recoveryData=data;renderRecovery();
  el('recovery-message').textContent='Observed '+dateText(data.observed_at)+'. '+(recoveryRequest?'The previous request is still unconfirmed. Retry preserves this exact request and key.':'Availability is advisory; admission rechecks authority, readiness and capacity.');
 }catch(error){
  if(!machineCurrent(g,id)||serial!==recoverySerial)return;
  recoveryData=null;renderRecovery();
  el('recovery-message').textContent='Recovery state unavailable: '+error.message;
 }
}
function beginRecovery(action,path,eligibility,tombstoneID){
 if(!canManage||recoveryBusy||recoveryRequest||!eligibility?.eligible)return;
 if(action==='delete'){
  const prompt=path.split('/').at(-3)==='publications'
   ?'Delete this publication? New restores are refused at once. Its remote objects are collected after the grace period; you can undo the deletion until collection starts. The remote reservation is released only after collection is verified.'
   :'Delete this snapshot? Deleting a local snapshot leaves its publications and their remote reservations in place. Active holds remain until durable cleanup completes.';
  if(!window.confirm(prompt))return;
 }
 if(['cancel','abort'].includes(action)&&!window.confirm('Request '+action+'? Active holds remain until durable cleanup completes.'))return;
 const body={key:crypto.randomUUID()};
 if(action==='delete-revoke'){
  if(path.split('/').at(-3)!=='publications'||!path.endsWith('/delete-revoke')||!validTombstoneID(tombstoneID))return;
  body.tombstone_operation_id=tombstoneID;
 }
 recoveryRequest={action,path,body};
 return sendRecovery();
}
async function sendRecovery(){
 if(!canManage||!recoveryRequest||recoveryBusy)return;
 const id=projectID,g=projectEpoch,request=recoveryRequest,access=recoveryEpoch;
 const current=()=>machineCurrent(g,id)&&access===recoveryEpoch;
 // Reads started before the mutation cannot describe its outcome.
 recoverySerial++;recoveryBusy=true;renderRecovery();
 try{
  const result=await api(request.path,'POST',request.body);
  if(!current())return;
  if(!validRecoveryAdmission(request,result)){
   el('recovery-message').textContent='The reply did not identify the expected recovery operation. Retry with the preserved key.';
   return;
  }
  recoveryRequest=null;
  const disclosure=/\/(snapshots|publications)\/[^/]+\/restore$/.test(request.path)?'Fork disclosure: '+forkDisclosureText(result?.fork_disclosure)+' ':'';
  if(request.action==='cancel'){
   el('recovery-message').textContent='Request accepted. Check publication '+result.publication.id+' for cancellation status and remaining reservations.';
  }else if(request.action==='delete-revoke'||(request.action==='delete'&&request.path.split('/').at(-3)==='publications')){
   const action=request.action==='delete'?'Delete':'Undo delete';
   el('recovery-message').textContent='Request accepted for '+action+' on publication '+result.tombstone.publication_id+'. Check the current retention and remote reservation below.';
  }else{
   el('recovery-message').textContent=disclosure+'Request accepted; completion requires observed runtime or cleanup evidence. '+JSON.stringify(result);
  }
 }catch(error){
  if(!current())return;
  if(error.status&&error.status<500&&error.status!==408&&error.status!==429){
   recoveryRequest=null;
   el('recovery-message').textContent=error.status===409&&error.message==='no_capacity'&&error.reason==='snapshot_initramfs_required'?'This snapshot cannot be restored. Capture a new snapshot from a profile with a pinned immutable initramfs.':'Request rejected: '+error.message;
  }else el('recovery-message').textContent='Reply unavailable. Retry preserves this exact request and key.';
 }finally{
  // Keep the previous rows disabled until their replacement has arrived.
  try{
   if(current()&&!recoveryRequest){
    const notice=el('recovery-message').textContent;
    await refreshRecovery();
    if(current())el('recovery-message').textContent=notice+' '+el('recovery-message').textContent;
   }
  }finally{
   if(current()){recoveryBusy=false;renderRecovery();}
  }
 }
}
el('refresh-recovery').addEventListener('click',()=>{if(!recoveryBusy)return refreshRecovery();});
el('recovery-latest').addEventListener('click',()=>{
 if(canManage&&!recoveryBusy&&!recoveryRequest&&restoreBefore)return refreshRecovery('');
});
el('recovery-older').addEventListener('click',()=>{
 const before=recoveryData?.next_restore_before;
 if(canManage&&!recoveryBusy&&!recoveryRequest&&before)return refreshRecovery(before);
});
el('retry-recovery').addEventListener('click',sendRecovery);

let operationSnapshot=null,operationNotification=null;
let projectID='', projectEpoch=0, canManage=false, templates=[], machines=[], machineRequest=null, machineBusy=false, machineTimer=null, pollCount=0, operationID='', operationDone=false, refreshSerial=0, selectedMachineID='', selectedGeneration=null;
let machinePages=[''],machineNext='';
function validMachinePage(list,project,view,after){
 if(!Array.isArray(list?.machines)||list.machines.length>100)return false;
 let last=after;
 for(const m of list.machines){
  if(m?.project_id!==project||typeof m.id!=='string'||!/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,127}$/.test(m.id)||m.id<=last||typeof m.observed_state!=='string'||!m.observed_state||(m.observed_state==='deleted')!==(view==='history'))return false;
  last=m.id;
 }
 return list.next_after===undefined||list.next_after===''||(list.machines.length>0&&list.next_after===last);
}
function changeMachinePage(direction){
 if(machineBusy||machineRequest||recoveryBusy||recoveryRequest)return;
 if(direction>0){if(!machineNext)return;machinePages.push(machineNext);}
 else if(direction<0){if(machinePages.length===1)return;machinePages.pop();}
 else machinePages=[''];
 machineNext='';machines=[];pollCount=0;renderMachines('Loading machines…');
 return refreshMachines();
}
function clearMachines(){operationSnapshot=null;operationNotification=null;machinePages=[''];machineNext='';el('machine-view').value='active';clearAndroidPanel();wakeSerial++;clearIdlePanel();accountPassword?.reset();clearPreviewPanel();clearFileStreamPanel();clearRecovery();clearTerminalPanel();clearDesktopPanel();disposeEventBudget();closeOperationEvents();eventNotice='';eventStoppedKey='';projectEpoch++;projectID='';canManage=false;templates=[];machines=[];machineRequest=null;machineBusy=false;operationID='';operationDone=false;selectedMachineID='';selectedGeneration=null;clearTimeout(machineTimer);machineTimer=null;el('machine-area').hidden=true;el('machine-list').replaceChildren();el('machine-template').replaceChildren();el('machine-operation').textContent='';el('machine-message').textContent='';el('template-info').textContent='';el('project-select').disabled=false;}
function machineCurrent(g,id){return g===projectEpoch&&id===projectID&&!!id;}
function machineControls(){const locked=!!machineRequest||machineBusy||!!recoveryRequest||recoveryBusy;el('project-select').disabled=locked;el('machine-template').disabled=locked||!canManage;el('create-machine').disabled=locked||!canManage||!templates.length;el('retry-machine').hidden=!machineRequest;el('retry-machine').disabled=machineBusy||!canManage;el('refresh-machines').disabled=machineBusy;
 el('machine-view').disabled=locked;
 el('machine-previous').disabled=locked||machinePages.length===1;
 el('machine-next').disabled=locked||!machineNext;
 el('machine-page').textContent='Page '+machinePages.length;
}
const forkFallback='No fork disclosure is available for this template or answer. A restore cold-boots a new machine in the same project. It copies the root and data disks byte for byte, including application data and credentials such as tokens, private keys and user SSH keys. Android forks also copy device identifiers, signed-in accounts, keystore keys and ADB keys. Only platform identity is reset (machine-id, hostname, D-Bus machine-id, systemd random seed and SSH host keys). Memory and running processes are excluded.';
function forkDisclosureText(d,fallback=forkFallback){
 if(!d||d.version!==1||typeof d.summary!=='string')return fallback;
 const summary=d.summary.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu,' ');
 return summary.trim()?summary:fallback;
}
function templateFork(id){const t=templates.find(t=>t.id===id);return forkDisclosureText(t?.fork_disclosure,forkDisclosureText(t?.android?.fork_disclosure));}
function androidInfo(id){const t=templates.find(t=>t.id===id);return t?.android&&typeof t.android==='object'?t.android:null;}
function androidLimitationsText(a){const l=a?.limitations;if(!l||l.version!==1||!Array.isArray(l.statements))return '';return '\nAndroid limitations:\n'+l.statements.filter(v=>typeof v==='string').slice(0,16).map(v=>'· '+v).join('\n');}
function templateInfo(){const t=templates.find(t=>t.id===el('machine-template').value);if(!t){el('template-info').textContent='No templates are available in this project.';return;}const s=t.spec;el('template-info').textContent=s.vcpus+' vCPU · '+s.memory_mib+' MiB guest RAM\n'+s.overhead_mib+' MiB reserved runtime overhead · '+s.disk_mib+' MiB disk reservation'+(s.snapshot_mib?' · '+s.snapshot_mib+' MiB snapshot reservation':'')+'\nNetwork: '+(s.network_mode==='restricted_ipv4_egress'?'Restricted IPv4 egress; private networks and peer machines blocked':s.network_mode?'Unsupported network mode':'No network interface')+networkLimitsText(t.effective_network_limits)+androidLimitationsText(t.android);}
function networkLimitsText(l){if(!l||typeof l!=='object')return '';const n=v=>Number.isSafeInteger(v)&&v>0?v:null;const up=n(l.egress_kbps),down=n(l.ingress_kbps),pps=n(l.egress_packets_per_second),rate=n(l.new_connections_per_second),conns=n(l.max_connections);if(!up||!down||!pps||!rate||!conns)return '';return '\nGuest network limits: '+up/1000+' Mbit/s out · '+down/1000+' Mbit/s in · '+pps+' packets/s out · '+rate+' new connections/s · '+conns+' concurrent connections';}
function machineActionAllowed(m,action){if(action==='checkpoint-damage-fence')return m.checkpoint_damage?.fence_available===true&&m.desired_state==='running'&&m.observed_state==='resuming';if(['checkpoint_damaged','checkpoint_lost','awaiting_operator_disposal'].includes(m.observed_state))return action==='checkpoint-delete'&&m.checkpoint_damage?.delete_available===true&&m.desired_state==='suspended';if(action==='checkpoint-suspend-abort')return m.suspend_abortable===true&&m.desired_state==='suspended';if(['cold_disposed','cold_target_recovered','cold_contained_recovered'].includes(m.observed_state))return action==='checkpoint-delete'&&m.desired_state==='suspended';if(m.cold_pending)return ['checkpoint-cold-dispose','checkpoint-cold-recover-uncertain','checkpoint-cold-recover-contained'].includes(action)&&m.desired_state==='running';if(['checkpoint-cold-dispose','checkpoint-cold-recover-uncertain','checkpoint-cold-recover-contained'].includes(action))return false;if(m.observed_state==='resume_refused')return (action==='checkpoint-abort'&&m.desired_state==='running')||(['checkpoint-delete','checkpoint-cold-recover'].includes(action)&&m.desired_state==='suspended');if(['checkpoint-abort','checkpoint-cold-recover'].includes(action))return false;if(m.cold_recovered){if(action==='start'&&(m.cold_source_held||m.checkpoint_held))return false;if(action==='delete'&&(m.cold_source_held||m.checkpoint_held))return false;if(action==='checkpoint-delete')return (m.cold_source_held===true||m.checkpoint_held===true)&&m.desired_state==='stopped'&&m.observed_state==='stopped'&&!!m.runtime_stopped_at;}if(m.observed_state==='recovery_required')return action==='checkpoint-delete'&&m.desired_state==='running';if(action==='checkpoint-delete')return false;const stopped=m.observed_state==='stopped'&&!!m.runtime_stopped_at;const running=m.observed_state==='running'&&m.runtime_current===true;if(action==='start')return m.desired_state==='stopped'&&stopped;if(action==='stop')return m.desired_state==='running'&&(running||stopped);return ['running','stopped'].includes(m.desired_state)&&(running||stopped);}
const checkpointDamageReasons={artifact_damaged:'A saved checkpoint file is damaged.',artifact_missing:'A saved checkpoint file is missing.',artifact_unreadable:'A saved checkpoint file cannot be read.',legacy_checkpoint:'This checkpoint was saved by an older version that kept no integrity record.',integrity_suspect:'This checkpoint failed an integrity check and is held for review.'};function checkpointDamageText(d){const reason=checkpointDamageReasons[d.reason]||'The saved checkpoint is damaged.';const disks=d.disk_data_preserved?'An intact copy of the saved disks remains. The saved RAM and running processes cannot be restored.':'No intact copy of the saved disks remains: the machine\'s disk data cannot be recovered from this checkpoint.';if(d.state==='diagnosed')return reason+' '+disks+(d.fence_available?' Resume cannot continue. Stopping the held resume keeps the checkpoint and its disks retained; nothing is deleted.':' The checkpoint is checked again before anything can change: a read error must persist across several checks.');if(d.state==='fencing')return reason+' '+disks+' Stopping the held resume.';if(d.state==='awaiting_operator_disposal')return reason+' This machine was deleted. A platform operator must remove the held checkpoint files; until then they are retained, and their storage is no longer charged to this project.';return reason+' '+disks+(d.delete_available?' Delete hands the held files to a platform operator for removal.':' Recovery and deletion of this checkpoint are not available yet. Its disks and reservations remain retained.');}function renderCheckpointDamage(item,m){const d=m.checkpoint_damage;item.append(textNode('p',checkpointDamageText(d)));if(!canManage)return;if(d.state==='diagnosed'&&d.fence_available){const b=textNode('button','Stop held resume — damaged checkpoint');b.type='button';b.disabled=!!machineRequest||machineBusy||!machineActionAllowed(m,'checkpoint-damage-fence');b.addEventListener('click',()=>beginMachine('checkpoint-damage-fence',m.id));item.append(b);}if(d.state==='fenced'&&d.delete_available){const b=textNode('button','Delete machine — operator removes held files');b.type='button';b.disabled=!!machineRequest||machineBusy||!machineActionAllowed(m,'checkpoint-delete');b.addEventListener('click',()=>beginMachine('checkpoint-delete',m.id));item.append(b);}}
function emptyMachinePage(){
 if(machinePages.length>1)return 'No machines on this page. Use Previous page to check earlier results.';
 return el('machine-view').value==='history'?'No deleted machines in this project.':'No active or pending machines in this project.';
}
function vmExitReason(cause){
 switch(cause){
  case 'oom_killed_own_limit':return 'The machine reached its memory limit';
  case 'oom_killed_ancestor':return 'Memory pressure outside the machine';
  case 'requested_stop':return 'Stop requested';
  case 'signaled':return 'Terminated by a signal';
  case 'exited':return 'Process exited';
  default:return 'Cause unknown';
 }
}
function runtimeEvidence(m){
 if(m.vmm_exit&&m.observed_state==='running')return 'VM process exit reported. Running was the last observation. This report does not restart the machine or release capacity.';
 return m.runtime_current===true?'Current':'Not current — do not assume running';
}
function renderMachines(emptyMessage=emptyMachinePage()){syncAndroidPanel();syncIdlePanel();syncPreviewPanel();syncFileStreamPanel();syncTerminalPanel();syncDesktopPanel();el('machine-list').replaceChildren();for(const m of machines){const item=document.createElement('li');item.append(textNode('strong',m.id));const fields=document.createElement('dl');for(const [k,v] of [['Desired',m.desired_state],['Observed',m.observed_state],['Runtime evidence',runtimeEvidence(m)],['Generation',m.generation],['Observed at',dateText(m.observed_at)],['Template',m.template_id],['Host',m.node_id]])fields.append(textNode('dt',k),textNode('dd',String(v??'Not reported')));if(m.checkpoint_held===true)fields.append(textNode('dt','Checkpoint reservation'),textNode('dd','Held'));
 if(m.vmm_exit)fields.append(textNode('dt','VM process exit'),textNode('dd',vmExitReason(m.vmm_exit.class)),textNode('dt','Exit reported at'),textNode('dd',dateText(m.vmm_exit.reported_at)));
 if(m.cold_source_held===true)fields.append(textNode('dt','Cold recovery source disk'),textNode('dd','Held'));
 item.append(fields);if(androidMachineAllowed(m)){const b=textNode('button','Android applications');b.type='button';b.onclick=()=>openAndroidPanel(m);item.append(b);}if(canManage&&m.desired_state!=='deleted'&&!m.checkpoint_damage&&!['recovery_required','resume_refused','cold_disposed','cold_target_recovered','cold_contained_recovered','checkpoint_damaged','checkpoint_lost','awaiting_operator_disposal'].includes(m.observed_state)){const power=textNode('button','Idle and wake');power.type='button';power.className='secondary';power.addEventListener('click',()=>openIdlePanel(m));item.append(power);}if(canManage&&m.desired_state==='suspended'&&m.observed_state==='suspended'){for(const kind of ['terminal','preview']){if(kind==='terminal'?!terminalEnabled:!previewEnabled)continue;const wake=textNode('button',kind==='terminal'?'Wake for terminal':'Wake for preview');wake.type='button';wake.className='secondary';wake.disabled=machineBusy;wake.addEventListener('click',()=>kind==='terminal'?openTerminalPanel(m,true):openPreviewPanel(m,true));item.append(wake);}}if(m.observed_state==='resume_refused'){item.append(textNode('p',m.desired_state==='running'?'Resume was refused before launch. Reservations remain held until the helper durably cancels this attempt.':'Resume attempt canceled. Checkpoint and disks remain retained. Ordinary resume is unavailable. Explicit cold recovery boots the saved disk pair and loses all saved RAM and running processes. The disk pair is crash-consistent, not application-consistent.'));if(canManage){const action=m.desired_state==='running'?'checkpoint-abort':'checkpoint-delete';const b=textNode('button',action==='checkpoint-abort'?'Cancel refused resume':'Delete checkpoint machine');b.type='button';b.disabled=!!machineRequest||machineBusy||!machineActionAllowed(m,action);b.addEventListener('click',()=>beginMachine(action,m.id));item.append(b);}}if(m.observed_state==='resume_refused'&&m.desired_state==='suspended'&&canManage){const b=textNode('button','Cold recover — lose RAM and processes');b.type='button';b.disabled=!!machineRequest||machineBusy;b.addEventListener('click',()=>beginMachine('checkpoint-cold-recover',m.id));item.append(b);}if(m.cold_pending||['cold_disposed','cold_target_recovered','cold_contained_recovered'].includes(m.observed_state)){item.append(textNode('p',m.cold_pending?'Cold recovery has not completed. Disposal can release its target reservation only after the helper proves no launch and removes owned preparation files. The source checkpoint remains retained.':(m.observed_state==='cold_contained_recovered'?'The contained launch was terminated and its target disks removed. The source checkpoint and disks remain retained and charged until verified deletion.':m.observed_state==='cold_target_recovered'?'The dead cold target and its disk changes were recovered and removed. The source checkpoint and disks remain retained and charged until verified deletion.':'Cold preparation was disposed without a launch. The source checkpoint and disks remain retained and charged until verified deletion.')));if(canManage){const action=m.cold_pending?'checkpoint-cold-dispose':'checkpoint-delete';const b=textNode('button',m.cold_pending?'Dispose cold preparation':'Delete retained checkpoint and disks');b.type='button';b.disabled=!!machineRequest||machineBusy||!machineActionAllowed(m,action);b.addEventListener('click',()=>beginMachine(action,m.id));item.append(b);}}if(m.cold_pending&&canManage){const b=textNode('button','Terminate contained uncertain launch');b.type='button';b.disabled=!!machineRequest||machineBusy;b.addEventListener('click',()=>beginMachine('checkpoint-cold-recover-contained',m.id));item.append(b);}if(m.cold_pending&&canManage){const b=textNode('button','Recover dead uncertain cold launch');b.type='button';b.disabled=!!machineRequest||machineBusy;b.addEventListener('click',()=>beginMachine('checkpoint-cold-recover-uncertain',m.id));item.append(b);item.append(textNode('p','Use only for an uncertain launch with dead executors. Recovery discards changes in the target disks and preserves the original checkpoint. Live or unproven executors remain held.'));}if(m.cold_recovered&&!m.cold_pending&&!['cold_disposed','cold_target_recovered','cold_contained_recovered'].includes(m.observed_state)&&m.desired_state!=='deleted'){item.append(textNode('p',m.cold_source_held?'Cold recovery uses a fresh boot. To delete: stop this runtime, collect its old checkpoint and disks, then delete the current machine. Both disk owners remain charged until their verified cleanup.':(m.checkpoint_held?'The current owner has retained execution checkpoints. After stopping it, use checkpoint cleanup to delete this machine and release its retained disks.':'The old checkpoint and source disks were collected. The stopped current machine can be started again or deleted.')));if(canManage&&machineActionAllowed(m,'checkpoint-delete')){const b=textNode('button',m.cold_source_held?'Collect old checkpoint and disks':'Delete checkpoint machine');b.type='button';b.disabled=!!machineRequest||machineBusy;b.addEventListener('click',()=>beginMachine('checkpoint-delete',m.id));item.append(b);}}if(m.suspend_abortable===true&&m.desired_state==='suspended'){item.append(textNode('p','The suspend failed after the guest was paused or before its checkpoint was saved. Cancelling it resumes this same guest without loss: its clock jumps forward and its network connections may have timed out. Suspend again afterwards if you still want a checkpoint.'));if(canManage){const b=textNode('button','Cancel failed suspend and resume');b.type='button';b.disabled=!!machineRequest||machineBusy||!machineActionAllowed(m,'checkpoint-suspend-abort');b.addEventListener('click',()=>beginMachine('checkpoint-suspend-abort',m.id));item.append(b);}}if(m.checkpoint_damage)renderCheckpointDamage(item,m);if(m.observed_state==='recovery_required'){item.append(textNode('p','The resumed runtime requires recovery. Compute and disk reservations remain held until verified checkpoint cleanup. Unresolved file transfers must be handled separately.'));if(canManage){const cleanup=textNode('button','Delete checkpoint machine');cleanup.type='button';cleanup.disabled=!!machineRequest||machineBusy||!machineActionAllowed(m,'checkpoint-delete');cleanup.addEventListener('click',()=>beginMachine('checkpoint-delete',m.id));item.append(cleanup);}}const detail=document.createElement('details');detail.append(textNode('summary','Machine details'),textNode('pre',JSON.stringify(m,null,2)));item.append(detail);if(fileStreamMachineAllowed(m)){const files=textNode('button','Workspace files');files.type='button';files.className='secondary';files.disabled=!!machineRequest||machineBusy;files.addEventListener('click',()=>openFileStreamPanel(m));item.append(files);}if(desktopMachineAllowed(m)){for(const mode of (canManage?["view","control"]:["view"])){const button=textNode("button",mode==="view"?"View desktop":"Control desktop");button.type="button";button.className="secondary";button.disabled=!!machineRequest||machineBusy;button.addEventListener("click",()=>openDesktopPanel(m,mode));item.append(button);}}if(terminalMachineAllowed(m)){const terminal=textNode('button','Terminal');terminal.type='button';terminal.className='secondary';terminal.disabled=!!machineRequest||machineBusy;terminal.addEventListener('click',()=>openTerminalPanel(m));item.append(terminal);}if(m.lifecycle_operation_id){const view=textNode('button',selectedMachineID===m.id?'Refresh lifecycle operation':'View operation');view.type='button';view.className='secondary';view.addEventListener('click',()=>viewMachineOperation(m.id,m.lifecycle_operation_id));item.append(view);}if(m.desired_state!=='deleted'&&!m.checkpoint_damage&&!['recovery_required','resume_refused','cold_disposed','cold_target_recovered','cold_contained_recovered','checkpoint_damaged','checkpoint_lost','awaiting_operator_disposal'].includes(m.observed_state)&&!['start','stop','delete'].some(action=>machineActionAllowed(m,action)))item.append(textNode('p','Waiting for a current running observation or confirmed clean stop. Lifecycle actions are unavailable while state is pending or uncertain.'));if(previewMachineAllowed(m)){const b=textNode('button','Web preview');b.type='button';b.className='secondary';b.addEventListener('click',()=>openPreviewPanel(m));item.append(b);}for(const action of ['start','stop','delete']){const button=textNode('button',action==='delete'?'Delete machine':action==='start'?'Start machine':'Stop machine');button.type='button';button.className='secondary';button.disabled=!canManage||!!machineRequest||machineBusy||!machineActionAllowed(m,action);button.addEventListener('click',()=>beginMachine(action,m.id));item.append(button);}el('machine-list').append(item);}if(!machines.length)el('machine-list').append(textNode('li',emptyMessage));machineControls();}
async function selectProject(id){clearMachines();projectID=id;el('project-select').value=id;if(!id)return;el('machine-area').hidden=false;pollCount=0;await refreshMachines();await refreshRecovery();}
function scheduleMachines(g,id){clearTimeout(machineTimer);if(!machineCurrent(g,id)||pollCount>=60||eventBudget?.expired)return;machineTimer=setTimeout(()=>{if(eventBudget?.expired)return;pollCount++;refreshMachines();},3000);}
async function refreshMachines(){let inventoryLoaded=false;const serial=++refreshSerial;const g=projectEpoch,id=projectID;if(!id)return;clearTimeout(machineTimer);try{const catalog=await api('/v1/projects/'+encodeURIComponent(id)+'/machine-templates');if(!machineCurrent(g,id)||serial!==refreshSerial)return;canManage=catalog.can_manage===true;
 // Viewers can still list machines. Discard manager-only recovery data,
 // including any read or mutation response still in flight across demotion.
 if(!canManage)clearRecovery();else el('recovery-area').hidden=false;
 templates=catalog.templates||[];const selected=el('machine-template').value;el('machine-template').replaceChildren();for(const t of templates){const option=textNode('option',t.spec.name+' · '+t.spec.vcpus+' vCPU · '+t.spec.memory_mib+' MiB · '+(t.spec.network_mode==='restricted_ipv4_egress'?'Restricted IPv4 egress':'No network'));option.value=t.id;el('machine-template').append(option);}el('machine-template').value=templates.some(t=>t.id===selected)?selected:(templates[0]?.id||'');templateInfo();machineControls();
 const after=machinePages.at(-1),view=el('machine-view').value;
 const list=await api('/v1/projects/'+encodeURIComponent(id)+'/machines?view='+view+'&limit=100'+(after?'&after='+encodeURIComponent(after):''));
 if(!machineCurrent(g,id)||serial!==refreshSerial)return;
 if(!validMachinePage(list,id,view,after))throw Error('The server returned an invalid machine page.');
 machineNext=list.next_after||'';machines=list.machines;inventoryLoaded=true;
 // A selected operation can outlive its row on this page (including deletion).
 if(selectedMachineID&&machines.some(m=>m.id===selectedMachineID)){const selected=machines.find(m=>m.id===selectedMachineID);const next=selected?.lifecycle_operation_id||'';if(next!==operationID||selected?.generation!==selectedGeneration){operationID=next;selectedGeneration=selected?.generation;operationDone=false;closeOperationEvents();el('machine-operation').textContent=next?'Lifecycle operation '+next+' — loading status.':'Lifecycle operation is no longer available in this project.';}}renderMachines();if(!machineRequest)el('machine-message').textContent=canManage?'Server observations are shown below.':'Read-only access. Machine changes require project owner, admin, or operator access.';if(operationID&&!operationDone){const requestedOperation=operationID;const op=await api('/v1/projects/'+encodeURIComponent(id)+'/operations/'+encodeURIComponent(operationID));if(!machineCurrent(g,id)||serial!==refreshSerial)return;if(requestedOperation!==operationID)return;const state=op?.Status??op?.status;
 // The operation GET may be ahead of replayed notifications. Compare
 // snapshots only for the same operation, including after a stream failure.
 const prior=operationSnapshot?.id===requestedOperation?operationSnapshot:null;
 // A legacy response may omit revision. Explicit null and conflicting
 // field spellings cannot stand in for absent evidence.
 const ambiguous=[['Revision','revision'],['ID','id'],['ProjectID','project_id'],['Status','status']].some(([a,b])=>Object.hasOwn(op??{},a)&&Object.hasOwn(op??{},b));
 const revision=Object.hasOwn(op??{},'Revision')?op.Revision:op?.revision;
 // A notification can arrive during an older GET. Let the queued
 // refresh read the newer state before acting on a stale terminal reply.
 const minimum=operationNotification?.id===requestedOperation?operationNotification.revision:0;
 if(operationEvents?.dirty&&eventWatchCurrent(operationEvents)&&(revision===undefined||revision<minimum))return;
 const validRevision=revision===undefined?!prior:Number.isSafeInteger(revision)&&revision>=minimum&&
  (!prior||revision>prior.revision||(revision===prior.revision&&state===prior.state));
 if(ambiguous||(op?.ID??op?.id)!==requestedOperation||(op?.ProjectID??op?.project_id)!==id||!['pending','running','succeeded','failed','canceled'].includes(state)||!validRevision){
  el('machine-operation').textContent='Lifecycle status could not be verified.';
  throw Error('The server returned an invalid operation.');
 }
 operationSnapshot=revision===undefined?null:{id:requestedOperation,revision,state};
 operationDone=['succeeded','failed','canceled'].includes(state);el('machine-operation').textContent='Lifecycle operation '+operationID+': '+state+'\n'+JSON.stringify(op.ObservedState??op.observed_state??{},null,2);}syncOperationEvents();if(eventNotice)el('machine-message').textContent+=' '+eventNotice;if(pollCount>=60)el('machine-message').textContent+=' Automatic refresh paused after 3 minutes. Refresh to check again.';else scheduleMachines(g,id);}catch(error){if(!machineCurrent(g,id)||serial!==refreshSerial)return;if(operationEvents)eventStoppedKey=operationEvents.key;closeOperationEvents();canManage=false;
 // A failed operation lookup does not invalidate a page already verified in this refresh.
 if(!inventoryLoaded){machines=[];machineNext='';}
 renderMachines(inventoryLoaded?undefined:'Inventory unavailable. Refresh to try again.');el('machine-message').textContent='Unable to refresh project access or machine state. '+error.message;scheduleMachines(g,id);}}
function viewMachineOperation(id,operation){closeOperationEvents();eventStoppedKey='';const m=machines.find(m=>m.id===id);if(!m||m.lifecycle_operation_id!==operation)return;selectedMachineID=id;selectedGeneration=m.generation;operationID=operation;operationDone=false;el('machine-operation').textContent='Lifecycle operation '+operation+' — loading status.';return refreshMachines();}
function beginMachine(action,id){if(!canManage||machineBusy||machineRequest)return;if(action!=='create'&&!machines.some(m=>m.id===id&&machineActionAllowed(m,action)))return;if(action==='checkpoint-cold-recover'&&!window.confirm('Cold boot from the retained crash-consistent disk pair? All saved RAM and running processes will be lost. This is not a memory resume.'))return;if(['delete','checkpoint-delete'].includes(action)){const sourceOnly=action==='checkpoint-delete'&&machines.some(m=>m.id===id&&m.cold_recovered&&m.cold_source_held&&!['cold_disposed','cold_target_recovered','cold_contained_recovered'].includes(m.observed_state));const message=sourceOnly?'Collect the old checkpoint and its source disks? The current stopped machine and its disks will be preserved. This collection cannot be undone.':'Delete this machine and its retained disks? This cannot be undone.';if(!window.confirm(message))return;}if(action==='checkpoint-cold-recover-contained'&&!window.confirm('Terminate any processes in this exact owned contained launch and discard its target disk changes? This is destructive recovery, not a clean stop. The original source checkpoint is preserved.'))return;if(action==='checkpoint-cold-recover-uncertain'&&!window.confirm('Recover this dead uncertain cold launch and discard all target disk changes? Only exact dead executors can be collected. The original source checkpoint is preserved.'))return;if(action==='checkpoint-cold-dispose'&&!window.confirm('Dispose this exact cold preparation? Cleanup proceeds only if no runtime launched. Its source checkpoint and disks remain retained; this attempt cannot be retried.'))return;if(action==='checkpoint-suspend-abort'&&!window.confirm('Cancel this failed suspend and resume the same guest? No checkpoint is kept; suspend again afterwards if you still want one.'))return;if(action==='checkpoint-damage-fence'&&!window.confirm('Stop the held resume of this damaged checkpoint? The saved RAM and running processes cannot be restored. Nothing is deleted; the checkpoint and disks stay retained.'))return;if(action==='checkpoint-abort'&&!window.confirm('Cancel this refused resume attempt? Its checkpoint and disks remain retained; ordinary resume will stay unavailable.'))return;const body={key:crypto.randomUUID()};if(action==='checkpoint-cold-recover')body.acknowledge_process_loss=true;if(action==='checkpoint-cold-recover-uncertain')body.acknowledge_target_data_loss=true;if(action==='checkpoint-cold-recover-contained'){body.acknowledge_target_data_loss=true;body.acknowledge_termination=true;}if(action==='create'){body.template_id=el('machine-template').value;if(!body.template_id)return;}machineRequest={action,target:id,path:'/v1/projects/'+encodeURIComponent(projectID)+'/machines'+(action==='create'?'':'/'+encodeURIComponent(id)+'/'+action),body};return sendMachine();}
function validAdmissionID(value){return typeof value==='string'&&/^[A-Za-z0-9_-]{1,128}$/.test(value);}
function validAdmissionEnvelope(result,field){
 return !!result?.[field]&&Object.keys(result).every(key=>key===field||(key==='replayed'&&typeof result.replayed==='boolean')||(field==='machine'&&key==='fork_disclosure'));
}
// Cold cleanup requests keep the original boot operation in the outer
// record. Follow the specific command the user just requested instead.
function coldAdmissionOperation(request,result){
 const r=result?.cold_recovery,c=r?.command;
 if(!validAdmissionEnvelope(result,'cold_recovery')||r.project_id!==projectID||r.machine_id!==request.target||
    !validAdmissionID(r.checkpoint_id)||!validAdmissionID(r.operation_id)||c?.machine_id!==request.target||
    c.action!=='machine.checkpoint.cold-recover'||c.operation_id!==r.operation_id||
    c.checkpoint_cold_recovery?.identity?.operation_id!==r.operation_id)return '';
 let selected=request.action==='checkpoint-cold-recover'?r.operation_id:'';
 for(const [action,command] of [['checkpoint-cold-dispose',r.disposal_command],['checkpoint-cold-recover-uncertain',r.launch_recovery_command],
  ['checkpoint-cold-recover-contained',r.contained_recovery_command]]){
  if(command===undefined)continue;
  if(!validAdmissionID(command?.operation_id)||command.operation_id===r.operation_id||command.cold?.identity?.operation_id!==r.operation_id)return '';
  if(action===request.action)selected=command.operation_id;
 }
 return selected;
}
// A replay can include commands admitted after the original request.
// Only the requested action identifies the operation to follow. A fenced
// deletion transfers custody without returning a node cleanup command.
function checkpointAdmissionOperation(request,result){
 if(request.action.startsWith('checkpoint-cold-'))return coldAdmissionOperation(request,result)||null;
 if(typeof result?.replayed!=='boolean')return null;
 if(request.action==='checkpoint-damage-fence'){
  const f=result.fence;
  return validAdmissionEnvelope(result,'fence')&&f.machine_id===request.target&&validAdmissionID(f.checkpoint_id)&&validAdmissionID(f.operation_id)?f.operation_id:null;
 }
 const cp=result.checkpoint,d=cp?.discovery,s=d?.source;
 if(!validAdmissionEnvelope(result,'checkpoint')||cp.project_id!==projectID||cp.machine_id!==request.target||!validAdmissionID(cp.id)||
    d?.checkpoint_id!==cp.id||s?.project_id!==projectID||s.machine_id!==cp.machine_id||!validAdmissionID(s.start_operation_id)||
    !validAdmissionID(s.suspend_operation_id)||s.start_operation_id===s.suspend_operation_id)return null;
 const matchesManifest=m=>m?.checkpoint_id===cp.id&&m.source?.project_id===s.project_id&&m.source.machine_id===s.machine_id&&
  m.source.start_operation_id===s.start_operation_id&&m.source.suspend_operation_id===s.suspend_operation_id;
 const distinct=id=>validAdmissionID(id)&&id!==s.start_operation_id&&id!==s.suspend_operation_id;
 switch(request.action){
 case 'suspend':return result.replayed||(cp.state==='discovering'&&!('suspend_command' in cp||'resume_command' in cp||'cleanup_command' in cp))?s.suspend_operation_id:null;
 case 'resume':{
  const c=cp.resume_command,r=c?.checkpoint_resume;
  return c?.machine_id===cp.machine_id&&c.action==='machine.resume'&&distinct(c.operation_id)&&
   r?.identity?.operation_id===c.operation_id&&matchesManifest(r.manifest)?c.operation_id:null;
 }
 case 'checkpoint-abort':{
  const c=cp.abort_command,id=c?.resume?.identity?.operation_id;
  return distinct(c?.operation_id)&&distinct(id)&&id!==c.operation_id&&matchesManifest(c.resume.manifest)?c.operation_id:null;
 }
 case 'checkpoint-suspend-abort':{
  const id=cp.suspend_abort?.operation_id;
  return distinct(id)?id:null;
 }
 case 'checkpoint-delete':{
  const c=cp.cleanup_command;
  if(cp.state==='damage_fenced')return c===undefined?'':null;
  return c?.machine_id===cp.machine_id&&distinct(c.operation_id)&&Array.isArray(c.checkpoints)&&
   c.checkpoints.some(pin=>pin?.checkpoint_id===cp.id)?c.operation_id:null;
 }
 default:return null;
 }
}
function validMachineAdmission(request,result){
 if(['create','start','restore'].includes(request.action)){
  const m=result?.machine;
  if(!validAdmissionEnvelope(result,'machine')||m.project_id!==projectID||!validAdmissionID(m.id)||!validAdmissionID(m.operation_id)||!validAdmissionID(m.current_operation_id))return false;
  if(request.action==='start')return m.id===request.target&&m.current_operation_id!==m.operation_id;
  return m.current_operation_id===m.operation_id&&(request.action!=='create'||m.template_id===request.body.template_id);
 }
 if(request.action!=='stop'&&request.action!=='delete')return false;
 const field=request.action==='stop'?'stop':'deletion',admission=result?.[field];
 return validAdmissionEnvelope(result,field)&&admission.machine_id===request.target&&validAdmissionID(admission.operation_id)&&
  validAdmissionID(admission.create_operation_id)&&admission.operation_id!==admission.create_operation_id;
}
function validRecoveryAdmission(request,result){
 if(request.action==='restore')return validMachineAdmission(request,result);
 const [, , , ,kind,target]=request.path.split('/');
 if(kind==='machines'&&request.action==='abort'){
  const c=result?.abort?.command,abort=result?.abort?.abort,r=abort?.spec?.restore;
  return validAdmissionEnvelope(result,'abort')&&c?.restore_project_id===projectID&&c.machine_id===target&&validAdmissionID(c.operation_id)&&
   r?.project_id===projectID&&r.operation_id===c.operation_id&&r.identity?.machine_id===target&&
   validAdmissionID(abort.abort_operation_id)&&abort.abort_operation_id!==c.operation_id;
 }
 if(kind==='publications'&&request.action==='cancel'){
  const p=result?.publication;
  return validAdmissionEnvelope(result,'publication')&&p.project_id===projectID&&p.id===target&&
   validAdmissionID(p.operation_id)&&validAdmissionID(p.cancel_operation_id)&&p.cancel_operation_id!==p.operation_id;
 }
 if(kind==='publications'&&['delete','delete-revoke'].includes(request.action)){
  const t=result?.tombstone;
  return validAdmissionEnvelope(result,'tombstone')&&t.project_id===projectID&&t.publication_id===target&&validAdmissionID(t.operation_id)&&
   (request.action==='delete'||(t.operation_id===request.body.tombstone_operation_id&&validAdmissionID(t.revoke_operation_id)&&t.revoke_operation_id!==t.operation_id));
 }
 if(kind!=='snapshots')return false;
 if(request.action==='publish'){
  const p=result?.publication;
  return validAdmissionEnvelope(result,'publication')&&p.project_id===projectID&&p.snapshot_id===target&&validAdmissionID(p.id)&&validAdmissionID(p.operation_id);
 }
 if(request.action==='delete'){
  const op=result?.operation,c=op?.command;
  return validAdmissionEnvelope(result,'operation')&&op.action==='delete'&&op.snapshot_id===target&&validAdmissionID(op.operation_id)&&
   c?.project_id===projectID&&c.action==='delete'&&c.snapshot_id===target&&c.operation_id===op.operation_id;
 }
 return false;
}
async function sendMachine(){if(!machineRequest||machineBusy||!canManage)return;const g=projectEpoch,id=projectID,request=machineRequest;let accepted=false;machineBusy=true;renderMachines();try{const result=await api(request.path,'POST',request.body);if(!machineCurrent(g,id))return;
 const checkpoint=request.action.startsWith('checkpoint-')||['suspend','resume'].includes(request.action);
 const checkpointOperation=checkpoint?checkpointAdmissionOperation(request,result):null;
 if(checkpoint ? checkpointOperation===null : !validMachineAdmission(request,result)){
  el('machine-message').textContent='The reply did not identify the requested machine and operation. Retry the same request with its preserved key.';
  return;
 }
 selectedMachineID=checkpoint?request.target:result.machine?.id||result.stop?.machine_id||result.deletion?.machine_id||'';selectedGeneration=result.machine?.generation??null;
 operationID=checkpoint?checkpointOperation:result.machine?.current_operation_id||result.machine?.operation_id||result.stop?.operation_id||result.deletion?.operation_id||'';
 operationDone=false;machineRequest=null;accepted=true;el('machine-operation').textContent='Request accepted. '+(operationID?'Lifecycle operation '+operationID+' status has not been confirmed.':'Refreshing observed state.');}catch(error){if(!machineCurrent(g,id))return;if(error.status&&error.status<500&&error.status!==408&&error.status!==429){machineRequest=null;el('machine-message').textContent='Request rejected: '+error.message;}else el('machine-message').textContent='The reply was lost or the service is unavailable. Retry the same request; its key and inputs are preserved.';}finally{if(machineCurrent(g,id)){machineBusy=false;renderMachines();if(accepted){pollCount=0;await refreshMachines();}}}}
el('project-select').addEventListener('change',()=>{if(!machineRequest&&!machineBusy&&!recoveryRequest&&!recoveryBusy)selectProject(el('project-select').value);});
el('machine-template').addEventListener('change',templateInfo);
el('create-machine').addEventListener('click',()=>beginMachine('create'));
el('retry-machine').addEventListener('click',sendMachine);
el('machine-view').addEventListener('change',()=>changeMachinePage(0));
el('machine-previous').addEventListener('click',()=>changeMachinePage(-1));
el('machine-next').addEventListener('click',()=>changeMachinePage(1));
el('refresh-machines').addEventListener('click',()=>{disposeEventBudget();closeOperationEvents();eventStoppedKey='';eventNotice='';pollCount=0;refreshMachines();});

// Notifications invalidate snapshots; they never supply operation or runtime state.
let operationEvents=null,eventStoppedKey='',eventNotice='',eventBudget=null;
function disposeEventBudget(){if(eventBudget)clearTimeout(eventBudget.timer);eventBudget=null;}
function ensureEventBudget(key){if(eventBudget?.key===key)return;disposeEventBudget();eventNotice='';eventStoppedKey='';const budget={key,expired:false,deadline:Date.now()+180000};eventBudget=budget;budget.timer=setTimeout(()=>{if(eventBudget!==budget)return;budget.expired=true;closeOperationEvents();clearTimeout(machineTimer);machineTimer=null;eventNotice='Live notifications and automatic refresh paused after 3 minutes. Refresh to reconnect.';el('machine-message').textContent=eventNotice;},180000);}
function closeOperationEvents(){const watch=operationEvents;operationEvents=null;if(watch){watch.source.close();}}
function eventWatchCurrent(watch){return operationEvents===watch&&machineCurrent(watch.projectEpoch,watch.project)&&operationID===watch.operation&&selectedGeneration===watch.generation&&!operationDone;}
function stopOperationEvents(watch,notice){if(!eventWatchCurrent(watch))return;eventStoppedKey=watch.key;closeOperationEvents();eventNotice=notice||'';if(notice)el('machine-message').textContent=notice;}
function refreshEventSnapshots(watch){if(!eventWatchCurrent(watch))return;if(watch.refreshing){watch.dirty=true;return;}watch.refreshing=true;Promise.resolve(refreshMachines()).finally(()=>{watch.refreshing=false;if(watch.dirty&&eventWatchCurrent(watch)){watch.dirty=false;refreshEventSnapshots(watch);}});}
function validOperationTime(value){
 // Match the server's time.Time JSON before deduplicating a replay.
 if(typeof value!=='string')return false;
 const parts=/^(\d{4}-\d\d-\d\d)T((?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d)(?:\.(\d{1,9}))?(Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)$/.exec(value);
 if(!parts)return false;
 const [,day,clock,fraction='',zone]=parts;
 // Date.parse can roll February 30 into March. Compare the calendar
 // day before applying the offset, and retain sub-millisecond precision
 // when excluding the Go zero instant.
 const date=new Date(day+'T00:00:00Z');
 if(!Number.isFinite(date.getTime())||date.toISOString().slice(0,10)!==day)return false;
 const instant=Date.parse(day+'T'+clock+zone);
 return Number.isFinite(instant)&&(instant!==Date.parse('0001-01-01T00:00:00Z')||/[1-9]/.test(fraction));
}
function parseOperationNotification(raw){
 if(typeof raw!=='string'||raw.length>2048)throw Error();
 const data=JSON.parse(raw);
 if(Object.keys(data).sort().join(',')!=='created_at,operation_id,revision,type')throw Error();
 // The wire object has exactly four scalar fields. JSON.parse collapses
 // repeated keys, so count member separators in the original valid JSON.
 // Skip strings, including timestamp colons and escaped quotes.
 let quoted=false,members=0;
 for(let i=0;i<raw.length;i++){
  if(quoted&&raw[i]==='\\'){i++;continue;}
  if(raw[i]==='"')quoted=!quoted;
  else if(!quoted&&raw[i]===':'){
   if(++members>4)throw Error();
   // Only revision is unquoted. Check its original decimal token before
   // rounding or underflow can turn a malformed replay into a duplicate.
   const value=raw.slice(i+1).trimStart();
   if(value[0]!=='"'&&value.split(/[\s,}]/,1)[0]!==String(data.revision))throw Error();
  }
 }
 if(members!==4)throw Error();
 return data;
}
function syncOperationEvents(){
 const key=projectEpoch+':'+projectID+':'+operationID+':'+selectedGeneration;
 if(!projectID||!operationID){closeOperationEvents();return;}ensureEventBudget(key);if(operationDone||pollCount>=60||eventBudget.expired){closeOperationEvents();return;}
 if(operationEvents?.key===key)return;closeOperationEvents();
 if(eventStoppedKey===key||typeof EventSource==='undefined')return;
 const source=new EventSource('/v1/projects/'+encodeURIComponent(projectID)+'/operations/'+encodeURIComponent(operationID)+'/events');
 const watch={source,key,project:projectID,operation:operationID,projectEpoch,generation:selectedGeneration,errors:0,count:0,revision:-1,refreshing:false,dirty:false};operationEvents=watch;
 // Native EventSource reconnects on the same object. Only the frame
 // count restarts; the durable revision and overall watch budget remain.
 source.onopen=()=>{if(eventWatchCurrent(watch))watch.count=0;};
 source.addEventListener('operation',event=>{
  if(!eventWatchCurrent(watch))return;
  try{if(++watch.count>64)throw Error();const data=parseOperationNotification(event.data);
   if(data.operation_id!==watch.operation||!Number.isSafeInteger(data.revision)||data.revision<0||data.revision>=64||data.type!==(data.revision===0?'operation.requested':'operation.transitioned')||!validOperationTime(data.created_at))throw Error();
   const cursor='v1:'+btoa(watch.project).replace(/=/g,'').replace(/\+/g,'-').replace(/\//g,'_')+':'+btoa(watch.operation).replace(/=/g,'').replace(/\+/g,'-').replace(/\//g,'_')+':'+data.revision;
   if(event.lastEventId!==cursor)throw Error();
   // Only the most recent cursor can be redelivered on reconnect.
   if(data.revision===watch.revision)return;
   if(data.revision!==watch.revision+1)throw Error();watch.revision=data.revision;
   // A replacement source starts replay at zero. Keep the highest verified
   // notification across disconnects and manual refresh for this operation.
   if(operationNotification?.id!==watch.operation||data.revision>operationNotification.revision)
    operationNotification={id:watch.operation,revision:data.revision};
   refreshEventSnapshots(watch);
  }catch{stopOperationEvents(watch,'Live notification history could not be verified. Refreshing authoritative snapshots; use Refresh to reconnect.');refreshMachines();}
 });
 source.onerror=()=>{if(!eventWatchCurrent(watch))return;watch.errors++;const stop=source.readyState===2||watch.errors>=3;if(stop)stopOperationEvents(watch,'Live notifications unavailable. Refreshing server status automatically. Use Refresh to reconnect.');else refreshEventSnapshots(watch);if(stop)refreshMachines();};
}


let idlePanel=null,idleTarget=null,idleRoot=null,wakeSerial=0;
function clearIdlePanel(){idlePanel?.dispose();idlePanel=null;idleTarget=null;idleRoot?.remove();idleRoot=null;}
function syncIdlePanel(){if(idleTarget&&(idleTarget.project!==projectID||idleTarget.manage!==canManage||!machines.some(m=>m.id===idleTarget.machine&&m.generation===idleTarget.generation&&m.desired_state!=='deleted')))clearIdlePanel();}
function openIdlePanel(m){clearIdlePanel();if(typeof window.AgentsIdleUI!=='function')return;idleRoot=document.createElement('section');idleRoot.className='panel';el('machine-area').append(idleRoot);idleTarget={project:projectID,machine:m.id,generation:m.generation,manage:canManage};idlePanel=new window.AgentsIdleUI({root:idleRoot,api,project:projectID,machine:m.id,manage:canManage});idleRoot.scrollIntoView?.({block:'start'});}

let terminalPanel=null,terminalTarget=null;
function terminalMachineAllowed(m){return terminalEnabled&&canManage&&m.desired_state==='running'&&m.observed_state==='running'&&m.runtime_current===true;}
function clearTerminalPanel(){if(terminalPanel)terminalPanel.dispose();terminalPanel=null;terminalTarget=null;el('terminal-panel').hidden=true;el('terminal-screen').replaceChildren();el('terminal-target').textContent='';}
function syncTerminalPanel(){if(!terminalTarget)return;const m=machines.find(value=>value.id===terminalTarget.machine);if(terminalTarget.waking&&projectID===terminalTarget.project&&canManage&&m&&['suspended','resuming','running'].includes(m.observed_state)){if(terminalMachineAllowed(m)){terminalTarget.generation=m.generation;terminalTarget.node=m.node_id;terminalTarget.waking=false;}return;}if(projectID!==terminalTarget.project||!m||!terminalMachineAllowed(m)||m.generation!==terminalTarget.generation||m.node_id!==terminalTarget.node)clearTerminalPanel();}
function revealTerminalPanel(){
 // Focus can interrupt an animated scroll before xterm enters the viewport.
 el('terminal-panel').scrollIntoView?.({block:'start',behavior:'instant'});
 const reconnect=el('terminal-reconnect');
 (reconnect.disabled?el('terminal-new'):reconnect).focus?.({preventScroll:true});
}
function openTerminalPanel(m,wake=false){if(!terminalMachineAllowed(m)&&!(wake&&terminalEnabled&&canManage&&m.desired_state==='suspended'&&m.observed_state==='suspended'))return;if(terminalTarget?.machine===m.id&&terminalTarget?.generation===m.generation){el('terminal-panel').hidden=false;revealTerminalPanel();return;}clearTerminalPanel();if(typeof window.AgentsTerminalUI!=='function'){el('machine-message').textContent='Terminal components are unavailable. Reload the page.';return;}terminalTarget={project:projectID,machine:m.id,generation:m.generation,node:m.node_id,waking:wake};el('terminal-panel').hidden=false;el('terminal-target').textContent='Machine '+m.id+' · generation '+m.generation;terminalPanel=new window.AgentsTerminalUI({element:el,api,project:projectID,machine:m.id,onDismiss:clearTerminalPanel});revealTerminalPanel();}
let fileStreamPanel=null,fileStreamTarget=null;
let androidPanel=null,androidTarget=null;
// A confirmed stop is current inventory evidence even if the desired state is still running.
function androidMachineAllowed(m){return fileStreamMachineAllowed(m)&&templates.find(t=>t.id===m.template_id)?.android_actions===true;}
function clearAndroidPanel(){androidPanel?.dispose();androidPanel=null;androidTarget=null;}
function syncAndroidPanel(){if(!androidTarget)return;const m=machines.find(v=>v.id===androidTarget.id);if(!m||!androidMachineAllowed(m)||m.generation!==androidTarget.generation||m.current_operation_id!==androidTarget.current_operation_id)clearAndroidPanel();}
function openAndroidPanel(m){if(!machines.includes(m)||!androidMachineAllowed(m))return;clearAndroidPanel();if(typeof window.AgentsAndroidUI!=="function")return;let root=document.getElementById("android-panel");if(!root){root=document.createElement("section");root.id="android-panel";el("machine-area").append(root);}androidTarget={...m};const android=androidInfo(m.template_id);androidPanel=new window.AgentsAndroidUI({root,api,project:projectID,machine:m.id,startOperationID:m.current_operation_id,limitations:android?.limitations,forkDisclosure:android?.fork_disclosure,onDisplayChange:async value=>{if(desktopTarget?.machine===m.id&&desktopTarget?.project===projectID)await desktopPanel?.orientationChange(value);}});root.scrollIntoView?.({block:"start"});}

function previewMachineAllowed(m){return previewEnabled&&canManage&&m.desired_state==='running'&&m.observed_state==='running'&&m.runtime_current===true;}
function clearPreviewPanel(){previewPanel?.dispose();previewPanel=null;previewTarget=null;el('preview-panel').hidden=true;}
function syncPreviewPanel(){if(!previewTarget)return;const m=machines.find(v=>v.id===previewTarget.machine);if(previewTarget.waking&&projectID===previewTarget.project&&canManage&&m&&['suspended','resuming','running'].includes(m.observed_state)){if(previewMachineAllowed(m)){previewTarget.generation=m.generation;previewTarget.node=m.node_id;previewTarget.waking=false;}return;}if(projectID!==previewTarget.project||!m||!previewMachineAllowed(m)||m.generation!==previewTarget.generation||m.node_id!==previewTarget.node)clearPreviewPanel();}
function openPreviewPanel(m,wake=false){if(!previewMachineAllowed(m)&&!(wake&&previewEnabled&&canManage&&m.desired_state==='suspended'&&m.observed_state==='suspended'))return;if(previewTarget?.project===projectID&&previewTarget?.machine===m.id&&previewTarget?.generation===m.generation&&previewTarget?.node===m.node_id){el('preview-panel').scrollIntoView?.({block:'start'});return;}clearPreviewPanel();if(typeof window.AgentsPreviewUI!=='function'){el('machine-message').textContent='Preview controls unavailable. Reload the page.';return;}previewTarget={project:projectID,machine:m.id,generation:m.generation,node:m.node_id,waking:wake};previewPanel=new window.AgentsPreviewUI({element:el,api,project:projectID,machine:m.id,onDismiss:clearPreviewPanel});el('preview-panel').hidden=false;}
function fileStreamMachineAllowed(m){return fileStreamEnabled&&canManage&&m.desired_state==='running'&&m.observed_state==='running'&&m.runtime_current===true;}
function clearFileStreamPanel(){if(fileStreamPanel)fileStreamPanel.dispose();fileStreamPanel=null;fileStreamTarget=null;el('file-transfer-panel').hidden=true;el('file-transfer-target').textContent='';}
function syncFileStreamPanel(){if(!fileStreamTarget)return;const m=machines.find(value=>value.id===fileStreamTarget.machine);if(projectID!==fileStreamTarget.project||!m||!fileStreamMachineAllowed(m)||m.generation!==fileStreamTarget.generation||m.node_id!==fileStreamTarget.node)clearFileStreamPanel();}
function openFileStreamPanel(m){if(!fileStreamMachineAllowed(m))return;if(fileStreamTarget?.machine===m.id&&fileStreamTarget?.generation===m.generation){el('file-transfer-panel').scrollIntoView?.({block:'start'});return;}clearFileStreamPanel();if(typeof window.AgentsFileStreamUI!=='function'){el('machine-message').textContent='File transfer components are unavailable. Reload the page.';return;}fileStreamTarget={project:projectID,machine:m.id,generation:m.generation,node:m.node_id};el('file-transfer-panel').hidden=false;el('file-transfer-target').textContent='Machine '+m.id+' · generation '+m.generation;fileStreamPanel=new window.AgentsFileStreamUI({element:el,api,project:projectID,machine:m.id,onDismiss:clearFileStreamPanel});el('file-transfer-panel').scrollIntoView?.({block:'start'});}
let desktopPanel=null,desktopTarget=null;
function desktopMachineAllowed(m){return desktopEnabled&&m.desired_state==='running'&&m.observed_state==='running'&&m.runtime_current===true;}
function clearDesktopPanel(){if(desktopPanel)desktopPanel.dispose();desktopPanel=null;desktopTarget=null;el('desktop-panel').hidden=true;el('desktop-screen').replaceChildren();el('desktop-target').textContent='';}
function syncDesktopPanel(){if(!desktopTarget)return;const m=machines.find(value=>value.id===desktopTarget.machine);if(projectID!==desktopTarget.project||!m||!desktopMachineAllowed(m)||(desktopTarget.mode==='control'&&!canManage)||m.generation!==desktopTarget.generation||m.node_id!==desktopTarget.node)clearDesktopPanel();}
function openDesktopPanel(m,mode){if(!desktopMachineAllowed(m)||(mode==='control'&&!canManage))return;if(desktopTarget?.machine===m.id&&desktopTarget?.generation===m.generation&&desktopTarget?.mode===mode){el('desktop-panel').scrollIntoView?.({block:'start'});return;}clearDesktopPanel();if(typeof window.AgentsDesktopUI!=='function'){el('machine-message').textContent='Desktop components are unavailable. Reload the page.';return;}desktopTarget={project:projectID,machine:m.id,generation:m.generation,node:m.node_id,mode};el('desktop-panel').hidden=false;el('desktop-target').textContent='Machine '+m.id+' · '+mode+' mode · generation '+m.generation;desktopPanel=new window.AgentsDesktopUI({element:el,api,project:projectID,machine:m.id,mode,android:templates.find(t=>t.id===m.template_id)?.android_actions===true,onDismiss:clearDesktopPanel});el('desktop-panel').scrollIntoView?.({block:'start'});}
window.addEventListener('pagehide',clearMachines);

const initialSessionEpoch=epoch;api('/v1/session').then(session=>{if(initialSessionEpoch===epoch)return workspace(session);}).catch(error=>{if(error.status!==401)message(error);});`
