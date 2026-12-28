import {createHash} from 'node:crypto';

// Local comparison only. The caller owns authenticated fixture preparation,
// verification that known IDs exist and unknown IDs do not, and capture of
// the raw responses before redirects. No cookies or tickets are needed here.
const surfaces = [
  ['terminal', 'terminals', 'shapebox-terminal-v1', 'terminal_denied'],
  ['desktop', 'desktops', 'shapebox-desktop-v1', 'desktop_denied'],
  ['file', 'file-transfers', 'shapebox-file-stream-v2', 'file_transfer_denied'],
  ['preview', 'previews']
];

function requireMatch(value) {
  if (!value) throw Error('A1 denial comparison failed');
}

function routes(project, known, unknown) {
  const machines = '/v1/projects/' + project + '/machines';
  const base = machines + '/' + known.machine + '/';
  const expected = [];
  function add(name, method, prefix, key, suffix = '', protocol = '', error = 'unauthorized') {
    expected.push({
      name, method, protocol, error,
      foreign: prefix + known[key] + suffix,
      unknown: prefix + unknown[key] + suffix
    });
  }
  add('machine', 'GET', machines + '?id=', 'machine');
  add('exec', 'GET', base + 'exec/', 'exec');
  add('job', 'GET', base + 'exec-jobs/', 'job');
  for (const [key, collection, protocol, error] of surfaces) {
    // Change only the leaf ID. Keep the same existing machine and project.
    const prefix = base + collection + '/';
    add(key, 'GET', prefix, key);
    add(key + '_ticket', 'POST', prefix, key, key === 'preview' ? '/bootstrap-tickets' : '/tickets');
    if (protocol) add(key + '_upgrade', 'GET', prefix, key,
      key === 'file' ? '/stream' : '/attach', protocol, error);
  }
  return expected;
}

function validateScope(scope) {
  const {origin, project_id, foreign_project_id, user_id, foreign_user_id,
    receipt_id, generation, known, unknown} = scope;
  const url = new URL(origin);
  requireMatch(url.origin === origin && url.protocol === 'https:');
  requireMatch(Number.isSafeInteger(generation) && generation > 0);
  const ids = [project_id, foreign_project_id, user_id, foreign_user_id, receipt_id];
  for (const key of ['machine', 'terminal', 'desktop', 'file', 'preview', 'exec', 'job']) ids.push(known[key], unknown[key]);
  requireMatch(ids.every(id => typeof id === 'string' && /^[a-f0-9]{32}$/.test(id)));
  requireMatch(new Set(ids).size === ids.length);
  return {ids, expected: routes(project_id, known, unknown)};
}

function compare(scope, captures) {
  const {origin, user_id, foreign_project_id, foreign_user_id, receipt_id, generation} = scope;
  const {ids, expected} = validateScope(scope);
  requireMatch(Array.isArray(captures) && captures.length === expected.length * 2);
  const statuses = {};
  for (const route of expected) {
    const pair = {};
    for (const side of ['foreign', 'unknown']) {
      const rows = captures.filter(row => row.path === route[side]);
      requireMatch(rows.length === 1);
      const [row] = rows;
      requireMatch(row.origin === origin && row.receipt_id === receipt_id &&
        row.foreign_project_id === foreign_project_id && row.generation === generation &&
        row.user_id === foreign_user_id && row.method === route.method &&
        row.protocol === route.protocol && row.opened === false &&
        row.content_type === 'application/json');
      requireMatch(row.status === 403 || row.status === 404);
      // A disabled broker also returns 404. Require corresponding successful
      // owner access on the exact known route before accepting a masked 404.
      if (row.status === 404 && side === 'foreign') {
        const owner = row.owner_control;
        requireMatch(owner.origin === origin && owner.receipt_id === receipt_id &&
          owner.user_id === user_id && owner.path === route.foreign &&
          owner.generation === generation && owner.opened === Boolean(route.protocol) &&
          owner.protocol === route.protocol && owner.method === route.method &&
          owner.status === (route.protocol ? 101 : route.method === 'POST' ? 201 : 200));
      }
      const error = row.status === 404 ? 'not_found' : route.error;
      const body = JSON.stringify({error});
      requireMatch(row.body === body || row.body === body + '\n');
      pair[side] = row;
    }
    requireMatch(pair.foreign.status === pair.unknown.status && pair.foreign.body === pair.unknown.body);
    statuses[route.name] = {foreign: pair.foreign.status, unknown: pair.unknown.status};
  }
  const correlation_sha256 = createHash('sha256')
    .update(JSON.stringify(['A1', origin, generation, ids, statuses])).digest('hex');
  return {version: 1, correlation_sha256, statuses, stream_opened: false};
}

// Redact parser and input errors as well as successful results.
export function compareA1Denials(scope, captures) {
  try {
    return compare(scope, captures);
  } catch {
    throw Error('A1 denial comparison failed');
  }
}

// Keep CSRF values in the same document. Navigation invalidates the
// handle. Capture one response in that page between both identity checks.
async function bindLogin({origin, foreign_user_id, foreign_project_id, project_id}) {
  function checkDocument() {
    if (location.origin !== origin || navigator.serviceWorker?.controller) throw Error();
  }
  async function get(path) {
    checkDocument();
    const response = await fetch(origin + path, {credentials: 'same-origin', redirect: 'error',
      cache: 'no-store', signal: AbortSignal.timeout(10000)});
    if (response.status !== 200 || response.url !== origin + path ||
        response.headers.get('content-type') !== 'application/json') throw Error();
    const body = await response.json();
    checkDocument();
    return body;
  }
  async function check() {
    const {user, csrf} = await get('/v1/session');
    if (user.id !== foreign_user_id || user.platform_admin !== false ||
        typeof csrf !== 'string' || !csrf) throw Error();
    const {projects} = await get('/v1/projects');
    if (!projects.some(p => p.id === foreign_project_id) ||
        projects.some(p => p.id === project_id)) throw Error();
    return csrf;
  }
  const initial = await check();
  const unchanged = async () => await check() === initial;
  unchanged.capture = async ({path, method, protocol}) => {
    checkDocument();
    if (protocol) {
      await new Promise((resolve, reject) => {
        const ws = new WebSocket('wss://' + location.host + path, protocol);
        let failed = false;
        const timer = setTimeout(() => { reject(); ws.close(); }, 5000);
        ws.onerror = () => { failed = true; };
        ws.onopen = ws.onmessage = () => { clearTimeout(timer); reject(); ws.close(); };
        ws.onclose = () => {
          clearTimeout(timer);
          if (failed) resolve();
          else reject();
        };
      });
      checkDocument();
      return null;
    }
    const ticket = method === 'POST';
    const terminal = path.includes('/terminals/');
    const headers = ticket || terminal ? {'X-CSRF-Token': initial} : {};
    if (ticket) headers['Content-Type'] = 'application/json';
    const response = await fetch(origin + path, {
      method, headers, credentials: 'same-origin', redirect: 'error', cache: 'no-store',
      signal: AbortSignal.timeout(5000),
      body: ticket ? JSON.stringify(terminal ? {mode: 'control'} : {}) : undefined
    });
    // Never return a successful response or ticket to the caller.
    if (response.status !== 403 || response.url !== origin + path ||
        response.headers.get('content-type') !== 'application/json') throw Error();
    const reader = response.body.getReader();
    const decoder = new TextDecoder('utf-8', {fatal: true, ignoreBOM: true});
    let body = '', bytes = 0;
    try {
      for (;;) {
        const {done, value} = await reader.read();
        if (done) break;
        bytes += value.byteLength;
        if (bytes > 128) throw Error();
        body += decoder.decode(value, {stream: true});
      }
      body += decoder.decode();
    } finally {
      await reader.cancel();
    }
    checkDocument();
    if (body !== '{"error":"unauthorized"}' && body !== '{"error":"unauthorized"}\n') throw Error();
    return {status: response.status, content_type: response.headers.get('content-type'), body};
  };
  return unchanged;
}

export async function observeA1Denials(page, scope, capture) {
  return observe(page, scope, capture);
}

// A failed WebSocket alone cannot establish which handler answered.
// Require the independently observed denial for this exact attempt.
export async function observeNativeA1Denials(page, scope, readUpgrade) {
  if (typeof readUpgrade !== 'function') throw Error('A1 denial comparison failed');
  return observe(page, scope, null, readUpgrade);
}

async function observe(page, scope, capture, readUpgrade) {
  try {
    scope = structuredClone(scope);
    const {expected} = validateScope(scope);
    const rows = [];
    const handle = await page.evaluateHandle(bindLogin, scope);
    try {
      for (const route of expected) {
        for (const side of ['foreign', 'unknown']) {
          if (rows.length) requireMatch(await handle.evaluate(check => check()) === true);
          const request = {path: route[side], method: route.method, protocol: route.protocol};
          let row;
          if (readUpgrade) {
            const response = await handle.evaluate((check, req) => check.capture(req), request);
            if (request.protocol) {
              requireMatch(response === null);
              const stop = new AbortController();
              let timer;
              try {
                const deadline = new Promise((_, reject) => {
                  timer = setTimeout(() => { reject(); stop.abort(); }, 5000);
                });
                row = structuredClone(await Promise.race([
                  readUpgrade(page, {...request}, stop.signal), deadline
                ]));
                requireMatch(row.status === 403);
              } finally {
                clearTimeout(timer);
                stop.abort();
              }
            } else {
              row = {...request, origin: scope.origin, receipt_id: scope.receipt_id,
                user_id: scope.foreign_user_id, foreign_project_id: scope.foreign_project_id,
                generation: scope.generation, opened: false, status: response.status,
                content_type: response.content_type, body: response.body};
            }
          } else {
            row = structuredClone(await capture(page, request));
          }
          requireMatch(row.path === route[side] && await handle.evaluate(check => check()) === true);
          rows.push(row);
          if (readUpgrade) await new Promise(resolve => setTimeout(resolve, 150));
        }
      }
    } finally {
      await handle.dispose();
    }
    return compare(scope, rows);
  } catch {
    throw Error('A1 denial comparison failed');
  }
}
