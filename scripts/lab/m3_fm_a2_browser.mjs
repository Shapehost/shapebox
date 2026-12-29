import {createHash} from 'node:crypto';

const validID = value => typeof value === 'string' && /^[a-f0-9]{32}$/.test(value);

// Runs entirely in a fresh dashboard page with W1's socketObserver installed.
// Keep the socket, login binding and response bodies inside the browser.
async function arm({origin, project_id, machine_id, generation, user_id, surface, role, session}) {
  function requireProof(ok) {
    if (!ok) throw Error('A2 observation refused');
  }
  requireProof(location.origin === origin);
  async function request(path, status = 200, options = {}) {
    requireProof(location.origin === origin && !navigator.serviceWorker?.controller);
    const response = await fetch(origin + path, {
      credentials: 'same-origin', redirect: 'error', cache: 'no-store',
      signal: AbortSignal.timeout(10000), ...options
    });
    requireProof(!navigator.serviceWorker?.controller && response.url === origin + path &&
      response.status === status && response.headers.get('content-type') === 'application/json');
    if (status !== 403) {
      const body = await response.json();
      requireProof(location.origin === origin && !navigator.serviceWorker?.controller);
      return body;
    }
    // Compare raw ASCII bytes so duplicate keys and trailing data cannot disappear in JSON parsing.
    const expected = '{"error":"unauthorized"}\n';
    let count = 0;
    for await (const chunk of response.body) {
      requireProof(count + chunk.length <= expected.length);
      for (const byte of chunk) requireProof(byte === expected.charCodeAt(count++));
    }
    requireProof(count >= expected.length - 1 && location.origin === origin &&
      !navigator.serviceWorker?.controller);
  }
  async function login() {
    const {user, csrf} = await request('/v1/session');
    requireProof(user.id === user_id && user.platform_admin === false &&
      typeof csrf === 'string' && csrf.length > 0);
    return csrf;
  }
  async function memberships() {
    const {projects} = await request('/v1/projects');
    return projects.filter(p => p.id === project_id);
  }
  const csrf = await login();
  const projects = await memberships();
  requireProof(projects.length === 1 && projects[0].role === role);
  const terminal = surface === 'terminal';
  const protocol = 'shapebox-' + surface + '-v1';
  const streams = () => window.__workflowSockets.filter(s => s.protocol === protocol);
  const [record] = streams();
  const sessionID = record.url.split('/').at(-2);
  const path = '/v1/projects/' + project_id + '/machines/' + machine_id +
    '/' + surface + 's/' + sessionID;
  requireProof(/^[a-f0-9]{32}$/.test(sessionID) &&
    record.url === 'wss://' + location.host + path + '/attach');
  const binding = terminal ? session : session.discovery;
  requireProof(session.user_id === user_id && session.id === sessionID &&
    binding.project_id === project_id && binding.machine_id === machine_id &&
    binding.machine_generation === generation &&
    (terminal || (binding.session_id === sessionID && binding.mode === 'view')));

  const socket = record.socket;
  function sameStream() {
    const all = streams();
    requireProof(all.length === 1 && all[0] === record && !record.clientClose);
  }
  sameStream();
  requireProof(record.opened && record.messages > 0 && !record.closed &&
    socket.readyState === WebSocket.OPEN && socket.protocol === protocol);
  const status = document.querySelector('#' + surface + '-status').textContent;
  requireProof(terminal ? status.startsWith('Connected.') :
    status === 'Connected in view-only mode.' && document.querySelector('#desktop-screen canvas'));

  let onClose;
  const closed = new Promise(resolve => {
    onClose = event => resolve(event.code === 4401 && event.reason === 'unauthorized');
    socket.addEventListener('close', onClose, {once: true});
  });
  return {
    dispose: () => socket.removeEventListener('close', onClose),
    async finish(started) {
      let timer;
      try {
        const timeout = new Promise(resolve => { timer = setTimeout(() => resolve(false), 10000); });
        requireProof(await Promise.race([closed, timeout]));
      } finally {
        clearTimeout(timer);
      }
      sameStream();
      requireProof(record.closed && record.closeCode === 4401 && record.closedAt >= started);
      await request(path + '/tickets', 403, {
        method: 'POST', headers: {'Content-Type': 'application/json', 'X-CSRF-Token': csrf},
        body: JSON.stringify(terminal ? {mode: 'control'} : {})
      });
      requireProof(await login() === csrf && (await memberships()).length === 0);
      sameStream();
      return record.closedAt - started;
    }
  };
}

// The operator supplies a separate, bounded administrator callback returning
// the decoded ProvisionReceipt. The caller owns reconciliation and restoration
// even when the callback or the subsequent observation fails. Never retry here.
// W1's browser and the coordinator must share the same host clock.
export async function observeMembershipRemoval(page, request, removeMember) {
  let handle;
  let stage = 'preflight';
  try {
    const {origin, project_id, machine_id, generation, user_id, surface, receipt_id} = request;
    const url = new URL(origin);
    if (url.protocol !== 'https:' || url.origin !== origin ||
        ![project_id, machine_id, user_id, receipt_id].every(validID) ||
        !Number.isSafeInteger(generation) || generation < 1 ||
        !['terminal', 'desktop'].includes(surface) || typeof removeMember !== 'function') {
      throw Error();
    }
    const skew = request.clock_error_ms;
    if (!Number.isSafeInteger(skew) || skew < 0 || skew > 1000) throw Error();
    const role = surface === 'terminal' ? 'operator' : 'viewer';
    const scope = {origin, project_id, machine_id, generation, user_id, surface, role};
    // Bind this stream to its fresh dashboard admission. A later GET
    // cannot show whether the admission was a replay.
    const path = origin + '/v1/projects/' + project_id + '/machines/' + machine_id + '/' + surface + 's';
    const button = surface === 'terminal' ? '#terminal-new' : '#desktop-connect';
    if (new URL(page.url()).origin !== origin ||
        !await page.evaluate(() => !navigator.serviceWorker?.controller)) throw Error();
    const [response] = await Promise.all([
      page.waitForResponse(r => r.url() === path && r.request().method() === 'POST' &&
        r.frame() === page.mainFrame(), {timeout: 30000}),
      page.locator(button).click({timeout: 10000})
    ]);
    if (response.status() !== 202 || response.fromServiceWorker()) throw Error();
    const admission = await response.json();
    if (admission.replayed !== false) throw Error();
    await page.waitForFunction(name => {
      const status = document.querySelector('#' + name + '-status')?.textContent;
      return name === 'terminal' ? status?.startsWith('Connected.') :
        status === 'Connected in view-only mode.' && !!document.querySelector('#desktop-screen canvas');
    }, surface, {timeout: 30000});
    handle = await page.evaluateHandle(arm, {...scope, session: admission[surface]});
    stage = 'removal';
    const target = Object.freeze({project_id, user_id, expected_role: role});
    const started = Date.now();
    const receipt = await removeMember(target);
    const received = Date.now();
    const issued = Date.parse(receipt.created_at);
    if (!validID(receipt.id) || receipt.action !== 'member.remove' ||
        receipt.project_id !== project_id || receipt.user_id !== user_id ||
        typeof receipt.created_at !== 'string' || !Number.isFinite(issued) ||
        received < started || issued < started - skew || issued > received + skew) throw Error();
    const correlation_sha256 = createHash('sha256')
      .update(JSON.stringify(['A2', scope, receipt_id, receipt.id])).digest('hex');
    stage = 'verification';
    const elapsed_ms = await handle.evaluate((observer, time) => observer.finish(time), started);
    if (!Number.isSafeInteger(elapsed_ms) || elapsed_ms < 0 || elapsed_ms > 10000 ||
        started + elapsed_ms < issued - skew || started + elapsed_ms > Date.now()) throw Error();
    return {
      version: 1, surface, mode: surface === 'terminal' ? 'control' : 'view',
      correlation_sha256, started_at: new Date(started).toISOString(),
      receipt_at: new Date(issued).toISOString(), clock_error_ms: skew,
      invocation_to_close_ms: elapsed_ms, receipt_to_close_ms: started + elapsed_ms - issued,
      close_code: 4401, reason: 'unauthorized', ticket_status: 403, same_login: true
    };
  } catch {
    throw Error('A2 ' + stage + ' failed');
  } finally {
    if (handle) {
      await handle.evaluate(observer => observer.dispose()).catch(() => {});
      await handle.dispose().catch(() => {});
    }
  }
}
