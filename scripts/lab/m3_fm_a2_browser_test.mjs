import test from 'node:test';
import assert from 'node:assert/strict';
import {runInNewContext} from 'node:vm';
import {observeMembershipRemoval} from './m3_fm_a2_browser.mjs';
import {observeA2Exchange} from './m3_fm_a2_exchange.mjs';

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
  const trace = {targets: [], tickets: [], disposed: false, releases: 0, polls: 0, refreshes: 0};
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
        user: {id: changes.user ?? user_id, platform_admin: !!changes.admin},
        csrf: changes.login ?? (removed && changes.relogin ? 'different' : 'private-csrf')
      });
      if (url === origin + '/v1/projects') {
        const membership = {id: project_id, role: changes.role ?? role};
        return response({projects: removed && !changes.retained ? [] :
          changes.duplicate ? [membership, membership] : [membership]});
      }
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
      if (!terminal && selector === '#refresh-machines') return {async click() { trace.refreshes++; }};
      assert.equal(selector, terminal ? '#terminal-new' : '#desktop-connect');
      return {async click() { trace.clicked = true; }};
    },
    async waitForResponse(match) {
      const inventory = {
        url: () => origin + '/v1/projects/' + project_id + '/machines?view=current', frame: () => window,
        fromServiceWorker: () => !!changes.workerPoll, request: () => ({method: () => 'GET'}), status: () => 200,
        json: async () => ({machines: [{id: machine_id, project_id, generation: changes.pollGeneration ?? 7,
          runtime_current: !changes.offline}]})
      };
      if (!terminal && match(inventory)) {
        trace.polls++;
        changes.onPoll?.(trace.polls);
        return inventory;
      }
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
        async dispose() { trace.disposed = true; trace.releases++; }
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
  return {scope, trace, page, remove, sandbox, restore() { removed = false; },
    run: () => observeMembershipRemoval(page, scope, remove)};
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

function exchangeFixture(surface = 'terminal', changes = {}) {
  const f = fixture(surface, changes);
  const peer = {
    ready: {stage: 'ready', request: {...f.scope}, challenge: '1'.repeat(32)},
    restored: {stage: 'restored', challenge: '2'.repeat(32)},
    sent: [], reads: 0,
    async receive() {
      switch (++this.reads) {
      case 1: return this.ready;
      case 2: {
        const receipt = await f.remove();
        if (changes.lostRemoval) throw Error('private receipt');
        return {stage: 'removed', receipt: {...receipt, ...changes.receipt}};
      }
      case 3:
        if (!changes.missing) f.restore();
        changes.onRestore?.(f, changes);
        return this.restored;
      default: throw Error('unexpected receive');
      }
    },
    async send(message) {
      this.sent.push(message);
      if (message.stage === changes.failSend || message.stage === 'failed' && changes.failedWrite) {
        throw Error('private transport');
      }
    }
  };
  return {...f, peer, run: () => observeA2Exchange(f.page, f.scope, peer)};
}

async function refusedExchange(f, expected) {
  await assert.rejects(f.run(), {message: 'A2 exchange failed'});
  assert.deepEqual(f.peer.sent.map(m => m.stage), [...expected, 'failed']);
  assert.deepEqual(f.peer.sent.at(-1), {stage: 'failed'});
  assert.ok(f.trace.targets.length <= 1);
  assert.ok(!JSON.stringify(f.peer.sent).includes('private'));
}

for (const surface of ['desktop', 'terminal']) {
  test('A2 ' + surface + ' exchanges only challenges and redacted evidence', async t => {
    t.mock.method(Date, 'now', () => 1800000000000);
    const f = exchangeFixture(surface);
    const result = await f.run();
    assert.deepEqual(f.peer.sent, [
      {stage: 'remove', challenge: f.peer.ready.challenge},
      {stage: 'observed', evidence: result},
      {stage: 'verified', challenge: f.peer.restored.challenge}
    ]);
    assert.equal(result.surface, surface);
    assert.equal(result.ticket_status, 403);
    assert.equal(result.close_code, 4401);
    assert.equal(f.peer.reads, 3);
    assert.equal(f.trace.targets.length, 1);
    assert.equal(f.trace.releases, 2);
    assert.equal(f.trace.refreshes, surface === 'desktop' ? 1 : 0);
    assert.equal(f.trace.polls, surface === 'desktop' ? 2 : 0);
    const wire = JSON.stringify(f.peer.sent);
    for (const value of [f.scope.origin, f.scope.user_id, f.scope.project_id, f.scope.machine_id,
      f.scope.receipt_id, 'private-csrf']) assert.ok(!wire.includes(value));
  });
}

test('A2 refuses any changed ready scope or challenge before admission', async () => {
  for (const key of Object.keys(exchangeFixture().scope)) {
    const f = exchangeFixture();
    f.peer.ready.request[key] = null;
    await refusedExchange(f, []);
    assert.ok(!f.trace.clicked);
  }
  for (const change of [
    f => { f.scope.unexpected = true; }, f => { f.peer.ready.request.extra = 'private'; },
    f => { f.peer.ready.stage = 'restored'; }, f => { f.peer.ready.extra = 'private'; },
    f => { f.peer.ready.challenge = '0'.repeat(32); }, f => { f.peer.ready.challenge = 'F'.repeat(32); },
    f => { delete f.peer.ready.challenge; }, f => { f.page.url = () => 'https://other.invalid'; }
  ]) {
    const f = exchangeFixture();
    change(f);
    await refusedExchange(f, []);
    assert.ok(!f.trace.clicked);
  }
});

test('A2 refuses a stale or unsafe panel before the removal command', async t => {
  let now = 1800000000000;
  t.mock.method(Date, 'now', () => now);
  for (const changes of [{admin: true}, {role: 'operator'}, {pollGeneration: 8}, {offline: true}, {workerPoll: true},
    {onPoll(count) { if (count === 2) now += 10000; }}]) {
    const f = exchangeFixture('desktop', changes);
    await refusedExchange(f, []);
    assert.equal(f.trace.targets.length, 0);
  }
});

test('A2 never retries an uncertain command or a failed notification', async () => {
  for (const changes of [{failSend: 'remove'}, {lostRemoval: true, failedWrite: true},
    {receipt: {extra: 'private'}}, {foreign: true}, {relogin: true}, {code: 4403}]) {
    const f = exchangeFixture('terminal', changes);
    await refusedExchange(f, ['remove']);
    assert.equal(f.trace.releases, 2);
    assert.ok(!f.trace.listener);
  }
  await refusedExchange(exchangeFixture('terminal', {failSend: 'observed'}), ['remove', 'observed']);
  await refusedExchange(exchangeFixture('terminal', {failSend: 'verified'}), ['remove', 'observed', 'verified']);
});

test('A2 verifies the original page, login, restored membership and fresh challenge', async () => {
  for (const onRestore of [
    (_, c) => { c.login = 'private-replacement'; }, (_, c) => { c.user = 'f'.repeat(32); },
    (_, c) => { c.admin = true; }, (_, c) => { c.role = 'viewer'; }, (_, c) => { c.duplicate = true; },
    f => { f.sandbox.navigator.serviceWorker.controller = {}; },
    f => { f.sandbox.document = {...f.sandbox.document}; },
    f => { f.page.mainFrame = () => ({}); }, f => { f.sandbox.window.__workflowSockets.length = 0; }
  ]) {
    const f = exchangeFixture('terminal', {onRestore});
    await refusedExchange(f, ['remove', 'observed']);
    assert.equal(f.trace.releases, 2);
  }
  await refusedExchange(exchangeFixture('desktop', {missing: true}), ['remove', 'observed']);
  for (const restored of [{stage: 'removed'}, {extra: true}, {challenge: '1'.repeat(32)},
    {challenge: '0'.repeat(32)}, {challenge: 'private'}]) {
    const f = exchangeFixture();
    Object.assign(f.peer.restored, restored);
    await refusedExchange(f, ['remove', 'observed']);
  }
});
