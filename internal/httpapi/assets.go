package httpapi

const page = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Agents Cloud</title><link rel="stylesheet" href="/app.css"><script src="/app.js" defer></script></head><body><header><a href="/" class="brand">Agents Cloud</a><span>Private infrastructure</span></header><main><section id="welcome"><p class="eyebrow">CONTROL PLANE</p><h1 id="title">Sign in to your workspace</h1><p id="intro">Manage access to your projects.</p></section><section class="panel"><form id="auth-form"><label id="token-field" hidden>Bootstrap token<input id="token" name="token" type="password" autocomplete="off"></label><label>Email<input id="email" name="email" type="email" autocomplete="username" required maxlength="254"></label><label>Password<input id="password" name="password" type="password" autocomplete="current-password" required maxlength="1024"></label><label id="project-field" hidden>First project<input id="project" name="project" maxlength="100" value="My project"></label><button id="submit" type="submit">Sign in</button></form><div id="workspace" hidden><div class="workspace-heading"><h2>Your projects</h2><button id="logout" type="button" class="secondary">Sign out</button></div><p id="identity"></p><ul id="projects"></ul></div><p id="message" role="status" aria-live="polite"></p></section><p class="footnote">Access is limited to projects you belong to.</p></main></body></html>`

const styles = `:root{color-scheme:dark;font-family:system-ui,-apple-system,sans-serif;color:#e8edf4;background:#111820}*{box-sizing:border-box}body{margin:0}header{padding:25px 5vw;border-bottom:1px solid #2d3846;display:flex;justify-content:space-between;align-items:center;color:#9baabd;font-size:13px}.brand{color:#e8edf4;text-decoration:none;font-size:20px;font-weight:700;letter-spacing:-.5px}main{max-width:590px;margin:70px auto;padding:0 24px}.eyebrow{font-size:11px;letter-spacing:2px;color:#7ed9bc}h1{font-size:34px;line-height:1.15;letter-spacing:-1px;margin:16px 0}#intro,.footnote,#identity{color:#9baabd;line-height:1.6}.panel{background:#1a2430;border:1px solid #334151;border-radius:14px;padding:28px;margin-top:28px}label{display:block;font-size:14px;font-weight:600;margin-bottom:20px}input{display:block;width:100%;margin-top:9px;padding:13px;border:1px solid #4a5b70;border-radius:7px;background:#111820;color:#fff;font:inherit}input:focus{outline:2px solid #7ed9bc;outline-offset:2px}button{background:#8be0c5;color:#10251f;border:0;border-radius:7px;padding:13px 20px;font:600 14px system-ui;cursor:pointer}button:disabled{opacity:.5;cursor:wait}#submit{width:100%}.secondary{background:transparent;border:1px solid #506176;color:#d4deea;padding:9px 13px}.workspace-heading{display:flex;align-items:center;justify-content:space-between;gap:15px}h2{font-size:20px;margin:0}ul{list-style:none;padding:0}li{padding:16px 0;border-top:1px solid #334151}li strong{display:block;font-size:17px}li span{font-size:13px;color:#9baabd}#message{color:#f0c987;line-height:1.5;margin-bottom:0}.footnote{font-size:12px}[hidden]{display:none!important}@media(max-width:500px){header span{display:none}main{margin-top:42px}.panel{padding:22px}h1{font-size:29px}}`

const script = `'use strict';
const el = id => document.getElementById(id);
let csrf = '';
const setup = location.pathname === '/setup';
async function api(path, method = 'GET', body) {
 const headers = {};
 if (method !== 'GET') { headers['Content-Type']='application/json'; if(csrf) headers['X-CSRF-Token']=csrf; }
 const response = await fetch(path,{method,headers,credentials:'same-origin',cache:'no-store',body:body===undefined?undefined:JSON.stringify(body)});
 const value = response.status===204 ? {} : await response.json();
 if(!response.ok) {const error=new Error(value.error||'request_failed');error.status=response.status;throw error;}
 return value;
}
function message(error) {
 const messages={unauthorized:'The email or password was not accepted. Please sign in again.',bootstrap_unavailable:'Bootstrap is unavailable or has already been completed.',invalid_request:'Check the supplied values and try again.',try_later:'Too many requests. Wait a moment and try again.',temporarily_unavailable:'The service is temporarily unavailable. Please try again.',invalid_csrf:'Your session changed. Reload the page and try again.'};
 el('message').textContent=messages[error.message]||'The request could not be completed.';
}
async function workspace(session) {
 csrf=session.csrf;el('auth-form').hidden=true;el('workspace').hidden=false;
 el('title').textContent='Your workspace';el('intro').textContent='Project access for your account.';
 el('identity').textContent=session.user.email;el('message').textContent='';
 const data=await api('/v1/projects');el('projects').replaceChildren();
 for(const project of data.projects||[]){const item=document.createElement('li');const name=document.createElement('strong');name.textContent=project.name;const role=document.createElement('span');role.textContent=project.role||'Member';item.append(name,role);el('projects').append(item);}
 if(!data.projects?.length)el('message').textContent='No project memberships are available for this account.';
}
if(setup){el('title').textContent='Set up Agents Cloud';el('intro').textContent='Create the first administrator and project using your one-time bootstrap token.';el('token-field').hidden=false;el('project-field').hidden=false;el('token').required=true;el('project').required=true;el('password').autocomplete='new-password';el('submit').textContent='Create workspace';}
el('auth-form').addEventListener('submit',async event=>{event.preventDefault();el('submit').disabled=true;el('message').textContent='';const body={email:el('email').value,password:el('password').value};if(setup){body.token=el('token').value;body.project=el('project').value;}try{const session=await api(setup?'/v1/bootstrap':'/v1/login','POST',body);el('password').value='';el('token').value='';history.replaceState(null,'','/');await workspace(session);}catch(error){message(error);}finally{el('submit').disabled=false;}});
el('logout').addEventListener('click',async()=>{try{await api('/v1/logout','POST',{});location.assign('/login');}catch(error){message(error);}});
api('/v1/session').then(workspace).catch(error=>{if(error.status!==401)message(error);});`
