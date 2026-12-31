// Isolated browser transport for the idle and dashboard A2 tests. Only the ordinary
// login arrives on stdin. The administrator and both writes stay in Go.
import assert from 'node:assert/strict';
import {createInterface} from 'node:readline';
import {loadBrowser} from '../lab/snapshot_recovery_browser.mjs';
import {BrowserAdapter, socketObserver} from '../lab/persistent_workflow_browser.mjs';
import {observeMembershipRemoval} from '../lab/m3_fm_a2_browser.mjs';
import {observeA2OnSocket} from '../lab/m3_fm_a2_channel.mjs';

const lines = createInterface({input: process.stdin})[Symbol.asyncIterator]();
const next = async () => JSON.parse((await lines.next()).value);
const report = (stage, closedMS) => process.stdout.write(JSON.stringify({stage, closedMS}) + '\n');
let browser, stage = 'configuration';
async function exercise() {
  const {origin, pin, token, user, project, machine, surface, role, dashboard} = await next();
  assert.match(origin, /^https:\/\/127\.0\.0\.1:[1-9]\d{0,4}$/);
  assert.equal(new URL(origin).origin, origin);
  assert.match(pin, /^[A-Za-z0-9+/]{43}=$/);
  assert.equal(Buffer.from(pin, 'base64').toString('base64'), pin);
  for (const id of [user, project, machine]) assert.match(id, /^[0-9a-f]{32}$/);
  assert(['terminal', 'desktop'].includes(surface));
  assert.equal(role, surface === 'terminal' ? 'operator' : 'viewer');
  stage = 'launch';
  const {chromium} = await loadBrowser(process.env.SHAPEBOX_PLAYWRIGHT_MODULE);
  browser = await chromium.launch({headless: true, args: [
    '--no-proxy-server', '--ignore-certificate-errors-spki-list=' + pin
  ]});
  const context = await browser.newContext({serviceWorkers: 'block'});
  await context.addCookies([{name: '__Host-shapebox', value: token, url: origin + '/',
    secure: true, httpOnly: true, sameSite: 'Strict'}]);
  await context.addInitScript(socketObserver);
  stage = 'navigation';
  const page = await context.newPage();
  await page.goto(origin, {timeout: 10000});
  if (dashboard !== undefined) {
    return await exerciseDashboard(page, {
      origin, project_id: project, user_id: user, machine_id: machine, surface,
      generation: dashboard.generation, receipt_id: dashboard.receipt_id, clock_error_ms: dashboard.clock_error_ms
    }, role, dashboard.private_channel === true);
  }
  stage = 'admission';
  const state = await page.evaluateHandle(async ({origin, user, project, machine, surface, role}) => {
    function check(ok) { if (!ok) throw Error(); }
    let csrf;
    async function request(path, status, data) {
      check(location.origin === origin && !navigator.serviceWorker?.controller);
      const options = {credentials: 'same-origin', cache: 'no-store', redirect: 'error',
        signal: AbortSignal.timeout(5000)};
      if (data) Object.assign(options, {method: 'POST', body: JSON.stringify(data),
        headers: {'Content-Type': 'application/json', 'X-CSRF-Token': csrf}});
      const response = await fetch(path, options);
      check(!navigator.serviceWorker?.controller && response.url === origin + path &&
        response.status === status && response.headers.get('content-type') === 'application/json');
      if (status !== 403) return response.json();
      // Compare raw ASCII bytes so duplicate keys and trailing data cannot disappear in JSON parsing.
      const expected = '{"error":"unauthorized"}\n';
      let count = 0;
      for await (const chunk of response.body) {
        check(count + chunk.length <= expected.length);
        for (const byte of chunk) check(byte === expected.charCodeAt(count++));
      }
      check(count >= expected.length - 1);
    }
    async function membership(expected) {
      const session = await request('/v1/session', 200);
      check(session.user.id === user && session.user.platform_admin === false);
      check(typeof session.csrf === 'string' && session.csrf && (!csrf || csrf === session.csrf));
      csrf = session.csrf;
      const {projects} = await request('/v1/projects', 200);
      const rows = projects.filter(p => p.id === project);
      check(expected ? rows.length === 1 && rows[0].role === role : rows.length === 0);
    }
    await membership(true);
    const terminal = surface === 'terminal';
    const base = '/v1/projects/' + project + '/machines/' + machine + '/' + surface + 's';
    const key = crypto.randomUUID();
    const admission = await request(base, 202, terminal ?
      {key, open_spec: {rows: 24, cols: 80, idle_timeout_ms: 60000, max_lifetime_ms: 120000}} :
      {key, mode: 'view'});
    const record = admission[surface];
    const binding = terminal ? record : record.discovery;
    check(admission.replayed === false && record.user_id === user && /^[0-9a-f]{32}$/.test(record.id));
    check(binding.machine_id === machine && binding.project_id === project &&
      (terminal || (binding.mode === 'view' && binding.session_id === record.id)));
    const path = base + '/' + record.id;
    const body = terminal ? {mode: 'control'} : {};
    const grant = await request(path + '/tickets', 201, body);
    check(typeof grant.ticket === 'string' && grant.ticket);
    const RFB = terminal ? null : (await import('/vendor/novnc/core/rfb.js')).default;
    const protocol = 'shapebox-' + surface + '-v1';
    const ws = new WebSocket('wss://' + location.host + path + '/attach', protocol);
    if (!terminal) ws.binaryType = 'arraybuffer';
    const closed = new Promise(resolve => ws.addEventListener('close', event => {
      resolve(event.code === 4401 && event.reason === 'unauthorized' ? Date.now() : 0);
    }, {once: true}));
    await new Promise((resolve, reject) => {
      const timer = setTimeout(reject, 10000);
      const ready = () => { clearTimeout(timer); resolve(); };
      ws.onerror = reject;
      ws.onopen = () => {
        ws.send(JSON.stringify({ticket: grant.ticket}));
        grant.ticket = null;
        if (terminal) return;
        const viewer = new RFB(document.querySelector('#screen'), ws, {shared: true});
        viewer.viewOnly = true;
        viewer.addEventListener('connect', ready, {once: true});
        viewer.addEventListener('securityfailure', reject, {once: true});
      };
      if (terminal) ws.onmessage = event => {
        const result = JSON.parse(event.data);
        if (result.session_id === record.id && result.status === 'running' &&
            result.next_sequence === 1 && !result.writer_lease) ready();
        else reject();
      };
    });
    const [stream] = window.__workflowSockets;
    function sameStream() {
      check(window.__workflowSockets.length === 1 && stream.socket === ws &&
        stream.opened && stream.messages > 0 && !stream.clientClose);
    }
    sameStream();
    check(ws.readyState === WebSocket.OPEN && ws.protocol === protocol);
    return {
      async denial() {
        let timer;
        try {
          const timeout = new Promise(resolve => { timer = setTimeout(() => resolve(0), 10000); });
          const at = await Promise.race([closed, timeout]);
          check(at && stream.closed && stream.closeCode === 4401);
          await request(path + '/tickets', 403, body);
          await membership(false);
          sameStream();
          return at;
        } finally {
          clearTimeout(timer);
        }
      },
      async restored() {
        await membership(true);
        sameStream();
      }
    };
  }, {origin, user, project, machine, surface, role});
  stage = 'revocation';
  report('ready');
  assert.equal(await next(), 'removed');
  stage = 'closure';
  report('denied', await state.evaluate(value => value.denial()));
  stage = 'restoration';
  assert.equal(await next(), 'restored');
  await state.evaluate(value => value.restored());
  await state.dispose();
  report('verified');
}

// The Go coordinator owns the only two CLI writes. This browser can request
// the preselected change once. It cannot supply any administrative arguments.
async function exerciseDashboard(page, scope, role, privateChannel) {
  stage = 'selection';
  const {origin, project_id, user_id, machine_id, generation, surface} = scope;
  const adapter = new BrowserAdapter();
  await adapter.select(page, scope);
  const name = surface === 'terminal' ? 'Terminal' : 'View desktop';
  await adapter.row(page, scope).getByRole('button', {name, exact: true}).click();
  if (privateChannel) {
    stage = 'private-channel';
    await observeA2OnSocket(page, scope);
    report('verified');
    return;
  }
  // Keep the original login inside this document through restoration.
  const login = await page.evaluateHandle(async ({origin, project_id, user_id, role}) => {
    async function read(path) {
      const r = await fetch(path, {credentials: 'same-origin', cache: 'no-store', redirect: 'error',
        signal: AbortSignal.timeout(5000)});
      if (r.url !== origin + path || r.status !== 200 || r.headers.get('content-type') !== 'application/json') throw Error();
      const result = await r.json();
      if (location.origin !== origin || navigator.serviceWorker?.controller) throw Error();
      return result;
    }
    const before = await read('/v1/session');
    if (before.user.id !== user_id || before.user.platform_admin !== false ||
        typeof before.csrf !== 'string' || !before.csrf) throw Error();
    return async () => {
      const session = await read('/v1/session');
      const {projects} = await read('/v1/projects');
      return session.user.id === user_id && session.user.platform_admin === false && session.csrf === before.csrf &&
        projects.length === 1 && projects[0].id === project_id && projects[0].role === role;
    };
  }, {origin, project_id, user_id, role});
  let requested = false, interrupted = false;
  try {
    stage = 'dashboard';
    const result = await observeMembershipRemoval(page, scope, async target => {
      assert.deepEqual(target, {project_id, user_id, expected_role: role});
      assert(!requested);
      requested = true;
      if (surface === 'desktop') {
        // Refresh, then wait for the next normal three-second inventory
        // poll. This leaves time for the five-second gateway check before
        // another refresh can dispose the panel. Keep replies and timers intact.
        stage = 'inventory';
        const prefix = origin + '/v1/projects/' + project_id + '/machines?view=';
        const inventory = () => page.waitForResponse(r => r.frame() === page.mainFrame() &&
          r.request().method() === 'GET' && r.url().startsWith(prefix), {timeout: 5000});
        const [refresh] = await Promise.all([inventory(), page.locator('#refresh-machines').click()]);
        for (const response of [refresh, await inventory()]) {
          assert.equal(response.status(), 200);
          assert(!response.fromServiceWorker());
          const {machines} = await response.json();
          assert.equal(machines.length, 1);
          assert.equal(machines[0].project_id, project_id);
          assert.equal(machines[0].id, machine_id);
          assert.equal(machines[0].generation, generation);
          assert.equal(machines[0].runtime_current, true);
        }
      }
      stage = 'revocation';
      assert(await login.evaluate(verify => verify()));
      assert(await page.evaluate(protocol => {
        const streams = window.__workflowSockets.filter(s => s.protocol === protocol);
        const [s] = streams;
        return streams.length === 1 && s.opened && !s.clientClose && !s.closed &&
          s.socket.readyState === WebSocket.OPEN;
      }, 'shapebox-' + surface + '-v1'));
      report('ready');
      const receipt = await next();
      if (receipt === 'interrupted') {
        interrupted = true;
        throw Error();
      }
      return receipt;
    });
    stage = 'closure';
    assert(requested && !interrupted && result.same_login);
    assert.equal(result.close_code, 4401);
    assert.equal(result.ticket_status, 403);
    report('denied', Date.parse(result.started_at) + result.invocation_to_close_ms);
    stage = 'restoration';
    assert.equal(await next(), 'restored');
    assert(await login.evaluate(verify => verify()));
    report('verified');
  } catch (error) {
    if (!interrupted || error.message !== 'A2 removal failed') throw error;
    report('interrupted');
  } finally {
    await login.dispose();
  }
}

try {
  await exercise();
} catch {
  report('failed-' + stage);
  process.exitCode = 1;
} finally {
  process.stdin.destroy();
  await browser?.close();
}
