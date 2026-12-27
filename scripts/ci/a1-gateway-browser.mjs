// TestA1GatewayBrowser supplies a one-use loopback fixture via stdin. The Go
// handler independently checks the HTTP denials hidden by the WebSocket API.
import assert from 'node:assert/strict';
import {loadBrowser} from '../lab/snapshot_recovery_browser.mjs';

import {observeNativeA1Denials} from '../lab/m3_fm_a1_observer.mjs';

let browser, stage = 'fixture';
try {
  let input = '';
  process.stdin.setEncoding('utf8');
  for await (const chunk of process.stdin) input += chunk;
  const {origin, pin, token, user, foreign, target, attempts, operatorToken, operator, controls, scope, dashboardAddr} = JSON.parse(input);
  assert.equal(origin, 'https://console.example.com');
  assert.match(dashboardAddr, /^127\.0\.0\.1:[1-9]\d{0,4}$/);
  assert(Number(dashboardAddr.split(':')[1]) <= 65535);
  assert.equal(scope.origin, origin);
  assert.equal(scope.foreign_user_id, user);
  assert.equal(scope.user_id, operator);
  assert.equal(scope.project_id, target);
  assert.equal(scope.foreign_project_id, foreign);
  assert.match(pin, /^[A-Za-z0-9+/]{43}=$/);
  assert.equal(Buffer.from(pin, 'base64').toString('base64'), pin);
  assert.equal(attempts.length, 6);
  assert.equal(new Set(attempts.map(row => row.Path)).size, 6);
  for (const {Path} of attempts) {
    assert.match(Path, /^\/v1\/projects\/[a-f0-9]{32}\/machines\/[a-f0-9]{32}\/(?:(?:desktops|terminals)\/[a-f0-9]{32}\/attach|file-transfers\/[a-f0-9]{32}\/stream)$/);
  }
  const {chromium} = await loadBrowser(process.env.SHAPEBOX_PLAYWRIGHT_MODULE);
  browser = await chromium.launch({headless: true, args: [
    '--no-proxy-server', '--host-resolver-rules=MAP console.example.com ' + dashboardAddr + ', MAP * ~NOTFOUND', '--ignore-certificate-errors-spki-list=' + pin
  ]});
  // A distinct operator profile must read the same three known resources.
  // Let Chromium generate all Origin and Sec-Fetch-* request metadata.
  stage = 'operator';
  assert.equal(controls.length, 7);
  assert.equal(new Set(controls).size, 7);
  assert.equal(controls[0], '/v1/projects/' + target + '/machines?id=' + scope.known.machine);
  for (const path of controls.slice(4)) {
    assert(attempts.some(row => row.Path.slice(0, row.Path.lastIndexOf('/')) === path));
  }
  const owner = await browser.newContext({serviceWorkers: 'block'});
  await owner.addCookies([{name: '__Host-shapebox', value: operatorToken, url: origin + '/',
    secure: true, httpOnly: true, sameSite: 'Strict'}]);
  const control = await owner.newPage();
  await control.goto(origin, {timeout: 10000});
  await control.evaluate(async ({origin, operator, controls, generation}) => {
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
      if (response.status !== 200) throw Error();
      const resource = await response.json();
      if (path === controls[0]) {
        if (resource.machines.length !== 1 || resource.machines[0].generation !== generation ||
            resource.machines[0].id !== path.split('?id=')[1]) throw Error();
      } else if (resource.id !== path.split('/').at(-1)) throw Error();
    }
  }, {origin, operator, controls, generation: scope.generation});
  await owner.close();

  const context = await browser.newContext({serviceWorkers: 'block'});
  await context.addCookies([{name: '__Host-shapebox', value: token, url: origin + '/',
    secure: true, httpOnly: true, sameSite: 'Strict'}]);
  const page = await context.newPage();
  await page.goto(origin, {timeout: 10000});
  stage = 'foreign';
  const proof = await observeNativeA1Denials(page, scope, async (current, request) => {
    assert(attempts.some(row => row.Path === request.path && row.Protocol === request.protocol));
    const reply = await current.evaluate(async path => {
      const response = await fetch('/_fixture/denial?path=' + encodeURIComponent(path), {
        credentials: 'same-origin', cache: 'no-store', redirect: 'error', signal: AbortSignal.timeout(5000)
      });
      if (response.status !== 200) throw Error();
      return response.json();
    }, request.path);
    return {...request, status: reply.status, content_type: reply.content_type, body: reply.body,
      origin, receipt_id: scope.receipt_id, generation: scope.generation,
      user_id: user, foreign_project_id: foreign, opened: false};
  });
  assert.equal(Object.keys(proof.statuses).length, 14);
  assert.equal(proof.stream_opened, false);
  process.stdout.write('seven controls, twenty-eight refused\n');
} catch {
  process.stdout.write(stage + ' failed\n');
  process.exitCode = 1;
} finally {
  await browser?.close();
}
