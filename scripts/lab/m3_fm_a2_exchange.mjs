import {observeMembershipRemoval} from './m3_fm_a2_browser.mjs';

const fields = ['origin', 'project_id', 'machine_id', 'generation', 'user_id', 'surface', 'receipt_id', 'clock_error_ms'];
const id = value => typeof value === 'string' && /^[a-f0-9]{32}$/.test(value);
const challenge = value => id(value) && value !== '0'.repeat(32);

function check(ok) {
  if (!ok) throw Error('A2 exchange failed');
}

function exact(value, keys) {
  check(value && typeof value === 'object' && [Object.prototype, null].includes(Object.getPrototypeOf(value)) &&
    Reflect.ownKeys(value).length === keys.length && keys.every(key => {
      const field = Object.getOwnPropertyDescriptor(value, key);
      return field?.enumerable && Object.hasOwn(field, 'value');
    }));
  return value;
}

// Retain the login binding in this document. Only a boolean leaves the page.
async function bindPage({origin, user_id, project_id, role, surface}) {
  const original = document;
  const href = location.href;
  function guard() {
    if (document !== original || location.href !== href || location.origin !== origin ||
        navigator.serviceWorker?.controller) throw Error();
  }
  async function read(path) {
    guard();
    const response = await fetch(origin + path, {
      credentials: 'same-origin', cache: 'no-store', redirect: 'error', signal: AbortSignal.timeout(5000)
    });
    if (response.url !== origin + path || response.status !== 200 ||
        response.headers.get('content-type') !== 'application/json') throw Error();
    const data = await response.json();
    guard();
    return data;
  }
  async function session() {
    const {user, csrf} = await read('/v1/session');
    if (user.id !== user_id || user.platform_admin !== false || typeof csrf !== 'string' || !csrf) throw Error();
    return csrf;
  }
  const login = await session();
  const protocol = 'shapebox-' + surface + '-v1';
  let active;
  return async restored => {
    if (await session() !== login) return false;
    const {projects} = await read('/v1/projects');
    const selected = projects.filter(project => project.id === project_id);
    if (selected.length !== 1 || selected[0].role !== role || await session() !== login) return false;
    const streams = window.__workflowSockets.filter(s => s.protocol === protocol);
    const [stream] = streams;
    if (streams.length !== 1 || !stream.opened || stream.clientClose) return false;
    if (restored) return stream === active && stream.closed && stream.closeCode === 4401;
    active = stream;
    return !stream.closed && stream.messages > 0 && stream.socket.readyState === WebSocket.OPEN;
  };
}

// As in the dashboard gateway test, let the next normal poll finish so a
// refresh cannot dispose of the desktop panel during the gateway check.
async function desktopReady(page, scope) {
  const prefix = scope.origin + '/v1/projects/' + scope.project_id + '/machines?view=';
  const inventory = () => page.waitForResponse(r => r.frame() === page.mainFrame() &&
    r.request().method() === 'GET' && r.url().startsWith(prefix), {timeout: 5000});
  const [refresh] = await Promise.all([inventory(), page.locator('#refresh-machines').click({timeout: 5000})]);
  for (const response of [refresh, await inventory()]) {
    check(response.status() === 200 && !response.fromServiceWorker());
    const {machines} = await response.json();
    const selected = machines.filter(machine => machine.id === scope.machine_id);
    check(selected.length === 1 && selected[0].project_id === scope.project_id &&
      selected[0].generation === scope.generation && selected[0].runtime_current === true);
  }
}

// The caller supplies one bounded, private transport and a previously
// selected W1 dashboard panel. The coordinator owns all writes and recovery.
export async function observeA2Exchange(page, request, exchange) {
  let login;
  try {
    const scope = Object.freeze({...exact(request, fields)});
    const {origin, project_id, machine_id, generation, user_id, surface, receipt_id, clock_error_ms} = scope;
    const url = new URL(origin);
    check(url.protocol === 'https:' && url.origin === origin &&
      [project_id, machine_id, user_id, receipt_id].every(id) && Number.isSafeInteger(generation) && generation > 0 &&
      ['terminal', 'desktop'].includes(surface) && Number.isSafeInteger(clock_error_ms) &&
      clock_error_ms >= 0 && clock_error_ms <= 1000);
    const role = surface === 'terminal' ? 'operator' : 'viewer';
    const frame = page.mainFrame(), address = page.url();
    const samePage = () => check(page.mainFrame() === frame && page.url() === address);
    check(new URL(address).origin === origin);
    const ready = exact(await exchange.receive(), ['stage', 'request', 'challenge']);
    const first = ready.challenge;
    check(ready.stage === 'ready' && challenge(first));
    const offered = exact(ready.request, fields);
    check(fields.every(key => Object.is(offered[key], scope[key])));
    samePage();
    login = await page.evaluateHandle(bindPage, {origin, user_id, project_id, role, surface});
    let requested = false;
    const evidence = await observeMembershipRemoval(page, scope, async target => {
      const started = Date.now();
      exact(target, ['project_id', 'user_id', 'expected_role']);
      check(!requested && target.project_id === project_id && target.user_id === user_id && target.expected_role === role);
      requested = true;
      if (surface === 'desktop') await desktopReady(page, scope);
      check(await login.evaluate(verify => verify(false)));
      samePage();
      const elapsed = Date.now() - started;
      check(elapsed >= 0 && elapsed < 10000);
      await exchange.send({stage: 'remove', challenge: first});
      const removed = exact(await exchange.receive(), ['stage', 'receipt']);
      check(removed.stage === 'removed');
      return exact(removed.receipt, ['id', 'action', 'user_id', 'project_id', 'created_at']);
    });
    samePage();
    check(requested && evidence.same_login === true && evidence.ticket_status === 403 && evidence.close_code === 4401);
    await exchange.send({stage: 'observed', evidence});
    const restored = exact(await exchange.receive(), ['stage', 'challenge']);
    const last = restored.challenge;
    check(restored.stage === 'restored' && challenge(last) && last !== first);
    check(await login.evaluate(verify => verify(true)));
    samePage();
    await exchange.send({stage: 'verified', challenge: last});
    return evidence;
  } catch {
    try { await exchange.send({stage: 'failed'}); } catch {}
    throw Error('A2 exchange failed');
  } finally {
    try { await login?.dispose(); } catch {}
  }
}
