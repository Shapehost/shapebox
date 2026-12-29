import test from 'node:test';
import assert from 'node:assert/strict';
import {runInNewContext} from 'node:vm';
import {observeMembershipRemoval} from './m3_fm_a2_browser.mjs';

function fixture(surface = 'terminal', changes = {}) {
  const origin = 'https://dashboard.invalid';
  const project_id = 'a'.repeat(32), machine_id = 'b'.repeat(32), user_id = 'c'.repeat(32);
  const id = 'd'.repeat(32);
  const scope = {clock_error_ms: 100, origin, project_id, machine_id, user_id, generation: 7, surface, receipt_id: 'e'.repeat(32)};
  const terminal = surface === 'terminal';
  const role = terminal ? 'operator' : 'viewer';
  const path = '/v1/projects/' + project_id + '/machines/' + machine_id + '/' + surface + 's/' + id;
  const binding = {project_id, machine_id, machine_generation: changes.generation ?? 7};
  const session = terminal ? {id, user_id, ...binding} :
    {id, user_id, discovery: {...binding, session_id: id, mode: changes.mode ?? 'view'}};
  const protocol = 'shapebox-' + surface + '-v1';
  const trace = {targets: [], tickets: [], disposed: false};
  const socket = {
    protocol, readyState: 1,
    addEventListener(type, fn) { if (type === 'close') trace.listener = fn; },
    removeEventListener(type, fn) { if (type === 'close' && trace.listener === fn) delete trace.listener; }
  };
  const record = {
    socket, protocol, url: 'wss://dashboard.invalid' + path + '/attach',
    opened: true, messages: changes.messages ?? 2, closed: false, clientClose: false
  };
  const window = {__workflowSockets: [record]};
  let removed = false;
  const sandbox = {
    navigator: {serviceWorker: {controller: changes.controlled ? {} : null}},
    location: new URL(origin), window, WebSocket: {OPEN: 1}, setTimeout, clearTimeout, AbortSignal,
    document: {querySelector: selector => selector === '#' + surface + '-status' ?
      {textContent: terminal ? 'Connected.' : 'Connected in view-only mode.'} : selector === '#desktop-screen canvas' ? {} : null},
    async fetch(url, options) {
      assert.equal(options.credentials, 'same-origin');
      assert.equal(options.redirect, 'error');
      const response = (body, status = 200) => ({
        status, url, headers: new Headers({'Content-Type': 'application/json'}), json: async () => {
          if (removed && changes.finalWorker && url === origin + '/v1/projects') {
            sandbox.navigator.serviceWorker.controller = {};
          }
          return body;
        }
      });
      if (url === origin + '/v1/session') return response({
        user: {id: user_id, platform_admin: !!changes.admin},
        csrf: removed && changes.relogin ? 'different' : 'private-csrf'
      });
      if (url === origin + '/v1/projects') return response({
        projects: removed && !changes.retained ? [] : [{id: project_id, role: changes.role ?? role}]
      });
      if (url === origin + path + '/tickets' && removed) {
        trace.tickets.push(options);
        const raw = changes.raw ?? JSON.stringify(changes.body ?? {error: 'unauthorized'}) + (terminal ? '\n' : '');
        const stream = changes.chunks && new ReadableStream({
          start(controller) {
            for (const part of changes.chunks) controller.enqueue(new TextEncoder().encode(part));
            controller.close();
          }
        });
        const result = new Response(stream ?? raw, {status: changes.status ?? 403,
          headers: {'Content-Type': changes.type ?? 'application/json'}});
        return Object.defineProperty(result, 'url', {value: changes.wrongURL ? origin + '/other' : url});
      }
      throw Error('unexpected request');
    }
  };
  const page = {
    url: () => origin,
    async evaluate(fn) { return runInNewContext('(' + fn.toString() + ')', sandbox)(); },
    mainFrame: () => window,
    locator(selector) {
      assert.equal(selector, terminal ? '#terminal-new' : '#desktop-connect');
      return {async click() { trace.clicked = true; }};
    },
    async waitForResponse(match) {
      const response = {
        url: () => origin + path.slice(0, -33), frame: () => window,
        fromServiceWorker: () => !!changes.workerAdmission,
        request: () => ({method: () => 'POST'}), status: () => 202,
        json: async () => ({[surface]: session, replayed: !!changes.replay})
      };
      assert.ok(match(response));
      return response;
    },
    async waitForFunction(fn, name) {
      assert.ok(runInNewContext('(' + fn.toString() + ')', sandbox)(name));
    },
    async evaluateHandle(fn, args) {
      const observer = await runInNewContext('(' + fn.toString() + ')', sandbox)(args);
      return {
        async evaluate(call, arg) { return call(observer, arg); },
        async dispose() { trace.disposed = true; }
      };
    }
  };
  async function remove(target) {
    trace.targets.push(target);
    if (changes.fault) throw Error('private administrator output');
    changes.beforeClose?.();
    removed = true;
    if (changes.workerAfter) sandbox.navigator.serviceWorker.controller = {};
    const code = changes.code ?? 4401;
    Object.assign(record, {closed: true, closeCode: code, closedAt: Date.now(), clientClose: !!changes.client});
    if (changes.replace) window.__workflowSockets.push({...record, closed: false});
    trace.listener({code, reason: changes.reason ?? 'unauthorized'});
    return {
      action: 'member.remove', id: 'f'.repeat(32), project_id,
      user_id: changes.foreign ? machine_id : user_id, created_at: new Date(changes.stale ? 0 : Date.now()).toISOString()
    };
  }
  return {scope, trace, run: () => observeMembershipRemoval(page, scope, remove)};
}

for (const surface of ['desktop', 'terminal']) {
  test('A2 ' + surface + ' observes a close during the callback and verifies refusal', async () => {
    const {scope, trace, run} = fixture(surface);
    const result = await run();
    const terminal = surface === 'terminal';
    assert.deepEqual(trace.targets, [{
      project_id: scope.project_id, user_id: scope.user_id, expected_role: terminal ? 'operator' : 'viewer'
    }]);
    assert.equal(trace.tickets.length, 1);
    const [post] = trace.tickets;
    assert.equal(post.method, 'POST');
    assert.equal(post.headers['X-CSRF-Token'], 'private-csrf');
    assert.deepEqual(JSON.parse(post.body), terminal ? {mode: 'control'} : {});
    assert.equal(result.mode, terminal ? 'control' : 'view');
    assert.equal(result.close_code, 4401);
    assert.equal(result.ticket_status, 403);
    assert.equal(result.same_login, true);
    assert.ok(result.invocation_to_close_ms >= 0 && result.receipt_to_close_ms >= -100);
    assert.match(result.correlation_sha256, /^[0-9a-f]{64}$/);
    for (const value of [scope.origin, scope.project_id, scope.user_id, scope.receipt_id, 'private-csrf']) {
      assert.ok(!JSON.stringify(result).includes(value));
    }
    assert.ok(trace.disposed && !trace.listener);
  });
}

test('A2 counts denial bytes across stream chunks', async () => {
  const chunks = ['{"err', 'or":"unauthorized"}', '\n'];
  assert.equal((await fixture('terminal', {chunks}).run()).ticket_status, 403);
  const {run, trace} = fixture('terminal', {chunks: [...chunks, ' ']});
  await assert.rejects(run(), {message: 'A2 verification failed'});
  assert.equal(trace.targets.length, 1);
  assert.ok(trace.disposed && !trace.listener);
});

test('A2 refuses unsafe fixtures before requesting removal', async () => {
  for (const changes of [{controlled: true}, {workerAdmission: true}, {replay: true}, {role: 'operator'}, {admin: true}, {generation: 8}, {mode: 'control'}, {messages: 0}]) {
    const {run, trace} = fixture('desktop', changes);
    await assert.rejects(run(), {message: 'A2 preflight failed'});
    assert.equal(trace.targets.length, 0);
    if (changes.controlled) assert.ok(!trace.clicked);
  }
});

test('A2 never retries or discloses a failed administrator call', async () => {
  for (const changes of [{stale: true}, {foreign: true}, {fault: true}]) {
    const {run, trace} = fixture('terminal', changes);
    await assert.rejects(run(), {message: 'A2 removal failed'});
    assert.equal(trace.targets.length, 1);
    assert.equal(trace.tickets.length, 0);
    assert.ok(trace.disposed && !trace.listener);
  }
});

test('A2 rejects unrelated closes, reconnects, ambiguous denials and login changes', async () => {
  for (const changes of [
    {client: true}, {code: 4403}, {reason: 'private peer output'}, {replace: true},
    {status: 401}, {body: {error: 'csrf'}}, {body: {error: 'unauthorized', extra: true}},
    {workerAfter: true}, {finalWorker: true}, {wrongURL: true}, {type: 'text/html'},
    {raw: '{"error":"other","error":"unauthorized"}'}, {raw: '{"error":"unauthorized"}' + ' '.repeat(4096)},
    {raw: '\uFEFF{"error":"unauthorized"}'}, {relogin: true}, {retained: true}
  ]) {
    const {run, trace} = fixture('terminal', changes);
    await assert.rejects(run(), {message: 'A2 verification failed'});
    assert.equal(trace.targets.length, 1);
    assert.ok(trace.disposed && !trace.listener);
  }
});

test('A2 includes time waiting for the administrator in the close bound', async t => {
  let now = Date.now();
  t.mock.method(Date, 'now', () => now);
  for (const delay of [10000, 10001]) {
    const {run, trace} = fixture('terminal', {beforeClose() { now += delay; }});
    if (delay === 10000) assert.equal((await run()).invocation_to_close_ms, delay);
    else await assert.rejects(run(), {message: 'A2 verification failed'});
    assert.equal(trace.targets.length, 1);
    assert.ok(trace.disposed && !trace.listener);
  }
});
