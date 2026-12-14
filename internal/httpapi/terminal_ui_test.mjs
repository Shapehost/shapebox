import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import vm from 'node:vm';
function fixture(){const els=new Map(),writes=[],calls=[];let render,term,controller;const el=id=>{if(!els.has(id))els.set(id,{hidden:false,disabled:false,textContent:'',handlers:{},addEventListener(n,f){this.handlers[n]=f},removeEventListener(n){delete this.handlers[n]},replaceChildren(){}});return els.get(id)};
 class Terminal{constructor(options){this.options=options;this.rows=22;this.cols=91;this.focusCount=0;this.osc=new Map();this.parser={registerOscHandler:(code,fn)=>{this.osc.set(code,fn);return{dispose:()=>this.osc.delete(code)}}};term=this}loadAddon(){}open(){}write(bytes,done){writes.push({bytes,done})}writeln(text){writes.push({text})}reset(){}focus(){this.focusCount++}dispose(){this.disposed=true}onData(fn){this.data=fn;return{dispose(){}}}onResize(fn){this.resize=fn;return{dispose(){}}}}
 class Controller{constructor(opts){render=opts.render;controller=this}connect(v){calls.push(['connect',v])}reconnect(){calls.push(['reconnect'])}disconnect(){calls.push(['disconnect'])}close(){calls.push(['close'])}input(v){calls.push(['input',v])}resize(r,c){calls.push(['resize',r,c])}dispose(){this.disposed=true}}
 const window={Terminal,FitAddon:{FitAddon:class{fit(){}}},AgentsTerminalController:Controller,location:{protocol:'https:',host:'example.test'}};
 vm.runInNewContext(readFileSync(new URL('./terminal_ui.js',import.meta.url),'utf8'),{window});const ui=new window.AgentsTerminalUI({element:el,api:async()=>({}),project:'p',machine:'m'});return {ui,el,term,controller,render,calls,writes};}
test('terminal only forwards input while connected and dispose suppresses renderer callback',()=>{const f=fixture();f.term.data('ignored');assert.equal(f.calls.length,0);f.render.state({status:'connected',terminalID:'t'});f.term.data('private');assert.equal(f.calls.at(-1)[0],'input');assert.equal(f.term.options.disableStdin,false);let acknowledged=false;f.render.write(new Uint8Array([65]),()=>{acknowledged=true});assert.equal(acknowledged,false);f.ui.dispose();f.writes[0].done();assert.equal(acknowledged,false);assert.equal(f.term.disposed,true);assert.equal(f.controller.disposed,true);f.term.data('late');assert.equal(f.calls.length,2)});
test('uncertainty offers explicit reconnect without replacement shell',()=>{const f=fixture();f.render.state({status:'uncertain',terminalID:'t'});assert.equal(f.el('terminal-new').disabled,true);assert.equal(f.el('terminal-reconnect').disabled,false);assert.equal(f.term.options.disableStdin,true);assert.deepEqual(f.calls,[]);f.el('terminal-reconnect').handlers.click();assert.deepEqual(f.calls,[['reconnect']]);f.render.gap({});assert.match(f.el('terminal-status').textContent,/Output gap/);assert.equal(f.term.options.scrollback,1000)});
test('new shell after confirmed close creates fresh controller only on explicit click',()=>{const f=fixture();const old=f.controller;f.render.state({status:'closed',terminalID:'t'});assert.equal(f.el('terminal-new').disabled,false);assert.deepEqual(f.calls,[]);f.el('terminal-new').handlers.click();assert.equal(old.disposed,true);assert.equal(f.calls.length,1);assert.equal(f.calls[0][0],'connect')});

test('safe controller notices are visible and terminal escape integrations are disabled',()=>{const f=fixture();f.render.state({status:'connected',terminalID:'t',message:'Input queue full. Wait before typing.'});assert.equal(f.el('terminal-status').textContent,'Input queue full. Wait before typing.');assert.equal(f.term.options.allowProposedApi,false);assert.equal(Object.keys(f.term.options.windowOptions).length,0);for(const method of ['activate','hover','leave'])assert.equal(typeof f.term.options.linkHandler[method],'function');for(const code of [0,1,2,8,52])assert.equal(f.term.osc.get(code)('untrusted escape content'),true);f.ui.dispose();assert.equal(f.term.osc.size,0)});

test('ambiguous creation offers explicit same-request retry without automatic action',()=>{const f=fixture();f.render.state({status:'error',creationPending:true,message:'Creation reply unavailable.'});assert.equal(f.el('terminal-new').textContent,'Retry same request');assert.equal(f.el('terminal-new').disabled,false);assert.deepEqual(f.calls,[]);f.el('terminal-new').handlers.click();assert.equal(f.calls.length,1);assert.equal(f.calls[0][0],'connect');f.render.state({status:'connected',terminalID:'t',creationPending:false});assert.equal(f.el('terminal-new').textContent,'New shell');assert.equal(f.el('terminal-new').disabled,true)});

test('connected transition sends fitted geometry once and reconnect sends latest size',()=>{const f=fixture();f.ui.fit.fit=()=>{f.term.rows=22;f.term.cols=91;f.term.resize({rows:22,cols:91})};f.render.state({status:'connected',terminalID:'t'});assert.deepEqual(f.calls,[['resize',22,91]]);assert.equal(f.term.focusCount,1);f.render.state({status:'connected',terminalID:'t',message:'Queue full'});assert.equal(f.calls.length,1);assert.equal(f.term.focusCount,1);f.render.state({status:'disconnected',terminalID:'t'});f.ui.fit.fit=()=>{f.term.rows=18;f.term.cols=44;f.term.resize({rows:18,cols:44})};f.ui.fitNow();assert.equal(f.calls.length,1);f.render.state({status:'connected',terminalID:'t'});assert.deepEqual(f.calls,[['resize',22,91],['resize',18,44]]);assert.equal(f.term.focusCount,2)});
test('confirmed ended proof disables input and requires explicit new shell action',()=>{const f=fixture();f.render.state({status:'closed',terminalID:'t',message:'Terminal exited with status 9. Start a new shell explicitly if needed.'});assert.equal(f.term.options.disableStdin,true);assert.equal(f.el('terminal-new').disabled,false);assert.equal(f.el('terminal-reconnect').disabled,true);assert.match(f.el('terminal-status').textContent,/status 9/);assert.equal(f.calls.length,0);f.term.data('ignored');assert.equal(f.calls.length,0);});

test('final output disables input and close but still permits disconnect',()=>{
 const f=fixture();
 f.render.state({status:'draining',terminalID:'t',message:'Reading final output.'});
 f.term.data('ignored');f.term.resize({rows:40,cols:100});
 assert.equal(f.term.options.disableStdin,true);
 for(const id of ['terminal-new','terminal-reconnect','terminal-close'])assert.equal(f.el(id).disabled,true);
 assert.equal(f.el('terminal-disconnect').disabled,false);
 assert.deepEqual(f.calls,[]);
 f.el('terminal-disconnect').handlers.click();
 assert.deepEqual(f.calls,[['disconnect']]);
});

test('pending create disables retry until disconnect or failure',()=>{
 const f=fixture(),create=f.el('terminal-new');
 f.render.state({status:'connecting',creationPending:true});
 assert.equal(create.disabled,true);
 assert.equal(f.el('terminal-disconnect').disabled,false);
 create.handlers.click();assert.deepEqual(f.calls,[]);
 f.render.state({status:'disconnected',creationPending:true});
 assert.equal(create.disabled,false);assert.equal(create.textContent,'Retry same request');
 create.handlers.click();assert.equal(f.calls.length,1);assert.equal(f.calls[0][0],'connect');
});
