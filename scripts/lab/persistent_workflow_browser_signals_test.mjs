// Static contract: every DOM selector, button name and status text the browser
// adapter waits on must be produced by the shipped dashboard on that path.
import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import {readFileSync,existsSync} from 'node:fs';
import {fileTransferSignals,transferOutcome} from './persistent_workflow_browser.mjs';
import {PUBLISH_REFUSED} from '../../internal/httpapi/file_stream_controller.js';

const read=path=>readFileSync(new URL(path,import.meta.url),'utf8');
const adapter=read('./persistent_workflow_browser.mjs');
const assets=read('../../internal/httpapi/assets.go');
const page=assets.slice(assets.indexOf('const page = `'),assets.indexOf('`',assets.indexOf('const page = `')+14));
const terminalUI=read('../../internal/httpapi/terminal_ui.js'),desktopUI=read('../../internal/httpapi/desktop_ui.js'),fileUI=read('../../internal/httpapi/file_stream_ui.js');
const code=adapter.split('\n').filter(l=>!l.trimStart().startsWith('//')).join('\n');

test('every element id the adapter selects exists in the dashboard page',()=>{
 const selectors=[...code.matchAll(/(?:locator|querySelector)\('([^']+)'/g)].map(m=>m[1]);
 const ids=new Set([...selectors.flatMap(s=>[...s.matchAll(/#([a-z][a-z0-9-]*)/g)].map(m=>m[1])),...[...code.matchAll(/getElementById\(id\)|e\('([a-z-]+)'\)/g)].map(m=>m[1]).filter(Boolean)]);
 assert(ids.size>=15,'selector extraction regressed');
 for(const id of ids)assert(page.includes(`id="${id}"`),'dashboard page lacks #'+id);
 assert(code.includes("'#terminal-screen .xterm-helper-textarea'")&&read('../../internal/httpapi/vendor/xterm.js').includes('xterm-helper-textarea'));
 assert(code.includes("'#desktop-screen canvas'")&&desktopUI.includes("new RFB(this.el('desktop-screen')"));
});

test('machine row buttons match the dashboard labels and viewer restriction',()=>{
 // The renderer can take default arguments. Isolate its declaration up to
 // the next top-level function so neighboring buttons cannot satisfy the test.
 const declarations=[...assets.matchAll(/^function renderMachines\([\s\S]*?(?=\n(?:async )?function )/gm)];
 assert.equal(declarations.length,1,'cannot isolate dashboard machine renderer');
 const renderMachines=declarations[0][0];
 new vm.Script('('+renderMachines+')'); // Require one complete function expression.
 const names=[...code.matchAll(/getByRole\('button',\{name:([^}]+?),exact:true\}/g)].flatMap(m=>[...m[1].matchAll(/'([^']+)'/g)].map(x=>x[1])).filter(n=>!['view'].includes(n));
 assert.deepEqual([...new Set(names)].sort(),['Control desktop','Terminal','View desktop','Workspace files']);
 for(const n of names)assert(renderMachines.includes(`'${n}'`)||renderMachines.includes(`"${n}"`),'row lacks button '+n);
 assert(renderMachines.includes('canManage?["view","control"]:["view"]'),'viewer must only get View desktop');
 assert(renderMachines.includes("item.append(textNode('strong',m.id))"),'row identity is the machine id <strong>');
 // row() binds to the request generation through the adjacent dt/dd pair.
 assert(renderMachines.includes("['Generation',m.generation]")&&renderMachines.includes("fields.append(textNode('dt',k),textNode('dd',String(v??'Not reported')))"),'row generation is a dt/dd pair');
 assert(code.includes(`page.locator('dt:text-is("Generation") + dd',{hasText:new RegExp('^'+q.generation+'$')})`),'machine row must be bound to the request generation');
 assert(/async select\(page,q\)\{[^\n]*await this\.row\(page,q\)\.waitFor\(\);\}/.test(code),'select() must wait for the generation-bound row');
 assert(assets.includes("option.value=project.id;el('project-select').append(option)"),'project option value is the project id');
});

test('connected-status prefixes are produced only by the connected states',()=>{
 const waits=[...code.matchAll(/querySelector\('#([a-z-]+)'\)\.textContent\.startsWith\('([^']+)'\)/g)].map(m=>[m[1],m[2]]);
 assert.deepEqual(waits.map(w=>w.join(':')).sort(),['desktop-status:Connected','desktop-status:Desktop unavailable','terminal-status:Connected.']);
 // attachDesktop() reads 'Desktop unavailable' only while no new desktop socket
 // exists: the dashboard shows it when ticket issuance (or session creation)
 // fails, never for a socket failure, which reads 'Desktop connection unavailable.'.
 const unavailable=[...desktopUI.matchAll(/state\('(Desktop unavailable[^']*)'\)/g)].map(m=>m[1]).sort();
 assert.deepEqual(unavailable,['Desktop unavailable. Retry explicitly or dismiss the panel.','Desktop unavailable. Retry the same session explicitly.']);
 assert(desktopUI.includes("socket.onerror=()=>{if(this.socket===socket){this.disconnect();this.state('Desktop connection unavailable.');}};"));
 // Every desktop attach goes through attachDesktop(): Connected only with a new open
 // desktop socket; a refused attach is that new socket closing, after which the
 // panel is disconnected and Connect is enabled again.
 assert.equal([...code.matchAll(/locator\('#desktop-connect'\)\.click\(\)/g)].length,1,'desktop attaches must use attachDesktop()');
 assert(desktopUI.includes("socket.onclose=()=>{if(this.socket===socket){this.disconnect();this.state('Disconnected. Reconnect checks this session again.');}};"));
 assert(desktopUI.includes("this.el('desktop-connect').disabled=this.busy||!!this.socket||this.rotationBlocked;"));
 const messages=vm.runInNewContext('('+terminalUI.match(/const messages=(\{.*?\});this\.el\(/)[1].replace(/this\.hasSession\?'[^']*':/,'')+')');
 assert(messages.connected.startsWith('Connected.'));for(const [k,v] of Object.entries(messages))if(k!=='connected')assert(!v.startsWith('Connected.'),k);
 const literals=[...desktopUI.matchAll(/'(Connected[^']*)'/g)].map(m=>m[1]);
 assert.deepEqual(literals.sort(),['Connected in view-only mode.','Connected. Keyboard and pointer control this machine.']);
 const connectLine=desktopUI.split('\n').find(l=>l.includes("rfb.addEventListener('connect'"));for(const l of literals)assert(connectLine.includes(l));
 for(const l of desktopUI.matchAll(/state\('([^']+)'\)/g))if(!literals.includes(l[1]))assert(!l[1].startsWith('Connected'),l[1]);
});

test('file panel success signal is the fresh-transfer completion text',()=>{
 const names=vm.runInNewContext('('+fileUI.match(/const names = (\{[\s\S]*?\n\});/)[1]+')',{PUBLISH_REFUSED});
 assert.equal(fileTransferSignals.success,names.complete);assert.equal(fileTransferSignals.idle,names.idle);
 assert.notEqual(fileTransferSignals.success,names.committed);
 assert(!/Upload committed/.test(code),'adapter must not wait for the status-check text');
 const ready=fileUI.match(/"(Download verified\.[^"]+)"/)[1];
 assert.deepEqual([...fileTransferSignals.inProgress].sort(),[names.preparing,names.sending,names.receiving,ready].sort());
 // Fresh upload/download resolve through emit("complete"); "committed" only via recover().
 const controller=read('../../internal/httpapi/file_stream_controller.js');
 const start=controller.slice(controller.indexOf('  async start(q) {'),controller.indexOf('  async transfer(record, e) {'));
 assert(start.includes('this.emit("complete");'));assert(!start.includes('emit("committed")'));
 // Every other text the panel can show is a settled failure for this adapter.
 const id='Transfer '+'c'.repeat(32),ok={id,upload_disabled:false,cancel_disabled:true,retry_disabled:true,save_disabled:true};
 const refusals=[...fileUI.matchAll(/textContent =\s+"([^"]+)"/g)].map(m=>m[1]).filter(t=>t!==ready);assert.equal(refusals.length,2);
 for(const [phase,text] of Object.entries(names))if(!['complete','idle','preparing','sending','receiving'].includes(phase))assert.equal(transferOutcome({...ok,status:text},'','put'),'failure',phase);
 for(const text of refusals)assert.equal(transferOutcome({...ok,status:text},'','put'),'failure',text);
});

test('desktop transport paths and protocol match the dashboard and gateway',()=>{
 assert(desktopUI.includes("this.base+'/'+encodeURIComponent(this.id)+'/attach'")&&desktopUI.includes("'/desktops'"));
 assert(code.includes("x.url.includes('/desktops/')"));
 assert(desktopUI.includes("'shapebox-desktop-v1'")&&code.includes("'shapebox-desktop-v1'"));
 assert(existsSync(new URL('../../internal/httpapi/vendor/novnc/core/rfb.js',import.meta.url))&&code.includes("import('/vendor/novnc/core/rfb.js')"));
});

test('every adapter wait is covered by a contract above',()=>{
 const waits=[...code.matchAll(/waitForFunction\(/g)];
 // 2 status waits (terminal Connected., and every desktop attach in
 // attachDesktop: Connected, or Desktop unavailable on a refused ticket),
 // 2 terminal output markers (WF_DONE_ and the WF_OK_/WF_NO_ predicate),
 // 1 socket-close observer.
 assert.equal(waits.length,5,'new adapter wait: add its dashboard contract to this test');
 // Both terminal waits look for token+nonce, which the typed command never
 // contains contiguously: the shell prints the token and nonce as one word.
 assert(code.includes(`printf '\\\\n%s%s\\\\n' 'WF_DONE_' "+shell(nonce)`)&&code.includes(`printf '\\\\n%s%s\\\\n' \\"$r\\" "+shell(nonce)`),'terminal markers must be printed, not typed');
 assert(!/file-transfer-[a-z-]+'\)\.(textContent|disabled)/.test(code.replace(/export function readTransferState[^\n]+/,'')),'file panel state must be read through readTransferState');
});
