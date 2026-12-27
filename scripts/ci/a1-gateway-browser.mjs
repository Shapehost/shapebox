// TestA1GatewayBrowser supplies a one-use loopback fixture via stdin. The Go
// handler independently checks the HTTP denials hidden by the WebSocket API.
import assert from 'node:assert/strict';
import {loadBrowser} from '../lab/snapshot_recovery_browser.mjs';

let browser;
try {
  let input = '';
  process.stdin.setEncoding('utf8');
  for await (const chunk of process.stdin) input += chunk;
  const {origin, pin, token, user, foreign, target, attempts} = JSON.parse(input);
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
  assert.equal(refused, 6);
  process.stdout.write('six refused\n');
} catch {
  process.exitCode = 1;
} finally {
  await browser?.close();
}
