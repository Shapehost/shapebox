// TestA1GatewayBrowser supplies a one-use loopback fixture via stdin. The Go
// handler independently checks the HTTP denials hidden by the WebSocket API.
import assert from 'node:assert/strict';
import {loadBrowser} from '../lab/snapshot_recovery_browser.mjs';

let browser;
try {
  let input = '';
  process.stdin.setEncoding('utf8');
  for await (const chunk of process.stdin) input += chunk;
  const {origin, pin, token, user, foreign, target, attempts, operatorToken, operator, controls} = JSON.parse(input);
  assert.match(origin, /^https:\/\/127\.0\.0\.1:[1-9]\d{0,4}$/);
  assert.equal(new URL(origin).origin, origin);
  assert.match(pin, /^[A-Za-z0-9+/]{43}=$/);
  assert.equal(Buffer.from(pin, 'base64').toString('base64'), pin);
  assert.equal(attempts.length, 6);
  assert.equal(new Set(attempts.map(row => row.Path)).size, 6);
  for (const {Path} of attempts) {
    assert.match(Path, /^\/v1\/projects\/[a-f0-9]{32}\/machines\/[a-f0-9]{32}\/(?:(?:desktops|terminals)\/[a-f0-9]{32}\/attach|file-transfers\/[a-f0-9]{32}\/stream)$/);
  }
  const {chromium} = await loadBrowser(process.env.SHAPEBOX_PLAYWRIGHT_MODULE);
  browser = await chromium.launch({headless: true, args: [
    '--no-proxy-server', '--ignore-certificate-errors-spki-list=' + pin
  ]});
  // A distinct operator profile must read the same three known resources.
  // Let Chromium generate all Origin and Sec-Fetch-* request metadata.
  assert.equal(controls.length, 3);
  for (const path of controls) {
    assert(attempts.some(row => row.Path.slice(0, row.Path.lastIndexOf('/')) === path));
  }
  const owner = await browser.newContext({serviceWorkers: 'block'});
  await owner.addCookies([{name: '__Host-shapebox', value: operatorToken, url: origin + '/',
    secure: true, httpOnly: true, sameSite: 'Strict'}]);
  const control = await owner.newPage();
  await control.goto(origin, {timeout: 10000});
  await control.evaluate(async ({origin, operator, controls}) => {
    if (location.origin !== origin) throw Error();
    function read(path, headers = {}) {
      return fetch(path, {headers, credentials: 'same-origin', cache: 'no-store',
        redirect: 'error', signal: AbortSignal.timeout(5000)});
    }
    const session = await (await read('/v1/session')).json();
    if (session.user.id !== operator || session.user.platform_admin !== false || !session.csrf) throw Error();
    for (const path of controls) {
      const terminal = path.includes('/terminals/');
      if (terminal) {
        const denied = await read(path);
        if (denied.status !== 403 || denied.headers.get('content-type') !== 'application/json' ||
            await denied.text() !== '{"error":"invalid_origin"}\n') throw Error();
      }
      const response = await read(path, terminal ? {'X-CSRF-Token': session.csrf} : {});
      if (response.status !== 200 || (await response.json()).id !== path.split('/').at(-1)) throw Error();
    }
  }, {origin, operator, controls});
  await owner.close();

  const context = await browser.newContext({serviceWorkers: 'block'});
  await context.addCookies([{name: '__Host-shapebox', value: token, url: origin + '/',
    secure: true, httpOnly: true, sameSite: 'Strict'}]);
  const page = await context.newPage();
  await page.goto(origin, {timeout: 10000});
  const refused = await page.evaluate(async ({origin, user, foreign, target, attempts}) => {
    async function read(path) {
      if (location.origin !== origin) throw Error();
      const response = await fetch(path, {credentials: 'same-origin', cache: 'no-store',
        redirect: 'error', signal: AbortSignal.timeout(5000)});
      if (response.status !== 200) throw Error();
      return response.json();
    }
    async function login() {
      const session = await read('/v1/session');
      const {projects} = await read('/v1/projects');
      if (session.user.id !== user || session.user.platform_admin !== false ||
          typeof session.csrf !== 'string' || !session.csrf ||
          !projects.some(p => p.id === foreign) || projects.some(p => p.id === target)) throw Error();
      return session.csrf;
    }
    const csrf = await login();
    let count = 0;
    for (const {Path, Protocol} of attempts) {
      const resource = Path.slice(0, Path.lastIndexOf('/'));
      const terminal = resource.includes('/terminals/');
      for (const method of ['GET', 'POST']) {
        const ticket = method === 'POST';
        const headers = ticket || terminal ? {'X-CSRF-Token': csrf} : {};
        if (ticket) headers['Content-Type'] = 'application/json';
        const response = await fetch(resource + (ticket ? '/tickets' : ''), {
          method, headers, credentials: 'same-origin', redirect: 'error', cache: 'no-store',
          signal: AbortSignal.timeout(5000),
          body: ticket ? JSON.stringify(terminal ? {mode: 'control'} : {}) : undefined
        });
        if (response.status !== 403 || response.headers.get('content-type') !== 'application/json' ||
            await response.text() !== '{"error":"unauthorized"}\n') throw Error();
        if (await login() !== csrf) throw Error();
        count++;
      }
      await new Promise((resolve, reject) => {
        const ws = new WebSocket('wss://' + location.host + Path, Protocol);
        const timer = setTimeout(reject, 5000);
        let failed = false;
        ws.onerror = () => { failed = true; };
        ws.onopen = ws.onmessage = () => { clearTimeout(timer); ws.close(); reject(); };
        ws.onclose = () => {
          clearTimeout(timer);
          if (failed) resolve();
          else reject();
        };
      });
      if (await login() !== csrf) throw Error();
      count++;
    }
    return count;
  }, {origin, user, foreign, target, attempts});
  assert.equal(refused, 18);
  process.stdout.write('three controls, eighteen refused\n');
} catch {
  process.exitCode = 1;
} finally {
  await browser?.close();
}
