// The shipped xterm UI in Chromium. A synthetic gateway holds the first read
// while actual ResizeObserver and keyboard events reach the controller.
import test from 'node:test';
import assert from 'node:assert/strict';
import {fileURLToPath} from 'node:url';
import {loadBrowser} from './snapshot_recovery_browser.mjs';

const modulePath = process.env.SHAPEBOX_PLAYWRIGHT_MODULE;
const asset = name => fileURLToPath(new URL('../../internal/httpapi/' + name, import.meta.url));

test('xterm preserves resize order, replays a pending resize on reconnect and shows final exit',
  {skip: !modulePath, timeout: 60000}, async t => {
  const {chromium} = await loadBrowser(modulePath);
  const browser = await chromium.launch();
  t.after(() => browser.close());
  const page = await browser.newPage();
  const errors = [];
  page.on('pageerror', e => errors.push(e.message));
  await page.route('**/*', route => route.fulfill({contentType:'text/html', body:`
    <!doctype html><div id="terminal-panel">
    <div id="terminal-screen" style="width:640px;height:340px"></div>
    <div id="terminal-status"></div>
    ${['new','reconnect','disconnect','close','dismiss'].map(name =>
      '<button id="terminal-'+name+'">'+name+'</button>').join('')}
    </div>`}));
  await page.goto('https://dashboard.test/');
  await page.addStyleTag({path:asset('vendor/xterm.css')});
  for (const file of ['vendor/xterm.js','vendor/addon-fit.js','terminal_controller.js','terminal_ui.js']) {
    await page.addScriptTag({path:asset(file)});
  }
  await page.evaluate(() => {
    const id = 'a'.repeat(32);
    window.framesSent = [];
    window.requests = [];
    window.WebSocket = class {
      constructor() {
        window.current = this;
        queueMicrotask(() => this.onopen());
      }
      send(text) {
        const f = JSON.parse(text);
        if (!f.ticket) window.framesSent.push(f);
      }
      close() {}
    };
    window.reply = (next_sequence, extra={}) => window.current.onmessage({data:JSON.stringify({
      version:1, session_id:id, agent_epoch:'b'.repeat(32), request_sha256:'c'.repeat(64),
      status:'running', first_offset:0, next_offset:0, next_sequence, ...extra
    })});
    window.ui = new window.AgentsTerminalUI({
      project:'1'.repeat(32), machine:'2'.repeat(32), element:id=>document.getElementById(id),
      api:async path => {
        window.requests.push(path);
        return path.endsWith('/tickets') ? {ticket:'t'.repeat(43)} : {terminal:{id}};
      }
    });
  });
  const last = () => page.evaluate(() => window.framesSent.at(-1));
  const reply = seq => page.evaluate(seq => window.reply(seq), seq);
  const resize = async width => {
    const old = await page.evaluate(width => {
      const cols = ui.term.cols;
      document.getElementById('terminal-screen').style.width = width+'px';
      return cols;
    },width);
    await page.waitForFunction(old => ui.term.cols !== old, old);
    return page.evaluate(() => ({rows:ui.term.rows,cols:ui.term.cols}));
  };
  await page.click('#terminal-new');
  await reply(1);
  assert.equal((await last()).op,'resize');
  await reply(2);
  assert.equal((await last()).op,'read');
  const first = await resize(780);
  await page.keyboard.type('x');
  const second = await resize(520);
  await reply(2);
  assert.deepEqual(await last(),{op:'resize',sequence:2,...first});
  await reply(3);
  assert.deepEqual(await last(),{op:'input',sequence:3,data:btoa('x')});
  await reply(4);
  const pending = {op:'resize',sequence:4,...second};
  assert.deepEqual(await last(),pending);
  const before = await page.evaluate(() => framesSent.length);
  await page.click('#terminal-disconnect');
  const current = await resize(880);
  await page.click('#terminal-reconnect');
  await reply(5);
  assert.equal(await page.evaluate(() => framesSent.length),before+1);
  assert.deepEqual(await last(),pending);
  await reply(5);
  assert.deepEqual(await last(),{op:'resize',sequence:5,...current});
  await reply(6);
  assert.equal((await last()).op,'read');
  await page.evaluate(() => reply(6,{status:'exited',closed:true,exit_code:17,data:btoa('DONE'),next_offset:4}));
  await page.waitForFunction(() => framesSent.at(-1).cursor === 4);
  await page.evaluate(() => reply(6,{status:'exited',closed:true,exit_code:17,next_offset:4}));
  assert.match(await page.textContent('#terminal-status'),/exited with status 17/);
  assert.equal(await page.evaluate(() => ui.term.buffer.active.getLine(0).translateToString(true)),'DONE');
  assert.equal(await page.isDisabled('#terminal-reconnect'),true);
  const paths = await page.evaluate(() => requests);
  assert.equal(paths.length,3);
  assert.equal(paths[1],paths[2]);
  assert.ok(paths[1].endsWith('/tickets'));
  assert.deepEqual(errors,[]);
});
