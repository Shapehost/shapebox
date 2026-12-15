import test from 'node:test';
import assert from 'node:assert/strict';
import https from 'node:https';
import {mkdtempSync, readFileSync, rmSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';

// Exercise the actual request handler without creating a TLS listener.
test('memory probe serves the complete account module as one response', async t => {
  let handle;
  t.mock.method(https, 'createServer', (_, handler) => {
    handle = handler;
    return {on() {}, listen() {}};
  });
  t.mock.method(process.stdin, 'on', () => {});
  t.mock.method(globalThis, 'setInterval', () => ({unref() {}}));
  const root = mkdtempSync(join(tmpdir(), 'memory-probe-assets-'));
  t.after(() => rmSync(root, {recursive:true, force:true}));
  const config = join(root, 'config.json');
  writeFileSync(config, JSON.stringify({file_hex:'', fb:{w:1,h:1}}));
  const argv = process.argv;
  try {
    process.argv = [process.execPath, 'fake', config, config, '0', config];
    await import('./memory_probe_fake.mjs');
  } finally {
    process.argv = argv;
  }

  async function get(url) {
    const response = {
      statusCode:200,
      headers:{},
      setHeader(name, value) { this.headers[name.toLowerCase()] = value; },
      end(bytes) { this.body = bytes; },
    };
    await handle({method:'GET', url}, response);
    return response;
  }

  const account = await get('/account-ui.js');
  const read = file => readFileSync(new URL('../../../internal/httpapi/' + file, import.meta.url));
  assert.equal(account.statusCode, 200);
  assert.equal(account.headers['content-type'], 'text/javascript; charset=utf-8');
  assert.deepEqual(account.body, Buffer.concat([
    read('account_ui.js'), Buffer.from('\n'), read('membership_ui.js'),
  ]));
  assert.equal((await get('/membership-ui.js')).statusCode, 404);
});
