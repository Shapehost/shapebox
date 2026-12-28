import test from 'node:test';
import {runInNewContext} from 'node:vm';
import assert from 'node:assert/strict';
import {compareA1Denials, observeA1Denials} from './m3_fm_a1_observer.mjs';

function fixture() {
  const id = n => n.toString(16).padStart(32, '0');
  const scope = {
    origin: 'https://dashboard.invalid', receipt_id: id(1), generation: 3,
    project_id: id(2), foreign_project_id: id(3), user_id: id(4), foreign_user_id: id(5),
    known: {machine: id(6), terminal: id(7), desktop: id(8), file: id(9), preview: id(10), exec: id(16), job: id(17)},
    unknown: {machine: id(11), terminal: id(12), desktop: id(13), file: id(14), preview: id(15), exec: id(18), job: id(19)}
  };
  const captures = [];
  const machines = '/v1/projects/' + scope.project_id + '/machines';
  const base = machines + '/' + scope.known.machine;
  for (const resource of [scope.known, scope.unknown]) {
    function record(path, method = 'GET', protocol = '', error = 'unauthorized') {
      captures.push({
        origin: scope.origin, receipt_id: scope.receipt_id, user_id: scope.foreign_user_id,
        foreign_project_id: scope.foreign_project_id, generation: scope.generation,
        path, method, protocol, opened: false, content_type: 'application/json',
        status: 403, body: JSON.stringify({error}) + '\n'
      });
    }
    const terminal = base + '/terminals/' + resource.terminal;
    const desktop = base + '/desktops/' + resource.desktop;
    const file = base + '/file-transfers/' + resource.file;
    const preview = base + '/previews/' + resource.preview;
    record(machines + '?id=' + resource.machine);
    record(terminal);
    record(terminal + '/tickets', 'POST');
    record(terminal + '/attach', 'GET', 'shapebox-terminal-v1', 'terminal_denied');
    record(desktop);
    record(desktop + '/tickets', 'POST');
    record(desktop + '/attach', 'GET', 'shapebox-desktop-v1', 'desktop_denied');
    record(file);
    record(file + '/tickets', 'POST');
    record(file + '/stream', 'GET', 'shapebox-file-stream-v2', 'file_transfer_denied');
    record(base + '/exec/' + resource.exec);
    record(base + '/exec-jobs/' + resource.job);
    record(preview);
    record(preview + '/bootstrap-tickets', 'POST');
  }
  return {scope, captures};
}

const refused = (scope, captures) => assert.throws(() => compareA1Denials(scope, captures),
  {message: 'A1 denial comparison failed'});

test('A1 matches all fourteen pairs independent of order and retains only redacted results', () => {
  const {scope, captures} = fixture();
  const proof = compareA1Denials(scope, captures);
  assert.deepEqual(compareA1Denials(scope, captures.reverse()), proof);
  assert.equal(Object.keys(proof.statuses).length, 14);
  for (const pair of Object.values(proof.statuses)) assert.deepEqual(pair, {foreign: 403, unknown: 403});
  assert.equal(proof.stream_opened, false);
  assert.match(proof.correlation_sha256, /^[0-9a-f]{64}$/);
  for (const value of [scope.origin, scope.project_id, scope.foreign_user_id, scope.known.file, '/v1/']) {
    assert(!JSON.stringify(proof).includes(value));
  }
});

test('A1 refuses missing, duplicated, misbound and opened responses on either side', () => {
  const {scope, captures} = fixture();
  refused(scope, captures.slice(1));
  for (const row of captures) {
    for (const change of [
      {generation: 2}, {foreign_project_id: scope.project_id}, {path: '/wrong'}, {user_id: scope.user_id}, {origin: 'https://other.invalid'},
      {receipt_id: scope.project_id}, {method: 'DELETE'}, {protocol: 'unrelated'},
      {opened: true}, {status: 101}, {status: 401}, {body: '{"error":"invalid_origin"}'},
      {body: '{"error":"unauthorized","detail":"private"}'}, {content_type: 'text/plain'}
    ]) {
      refused(scope, captures.map(item => item === row ? {...row, ...change} : item));
    }
  }
  captures[0] = captures[14];
  refused(scope, captures);
});

test('A1 rejects fixture reuse, generic upgrade errors and byte differences', () => {
  const {scope, captures} = fixture();
  refused({...scope, foreign_project_id: scope.project_id}, captures);
  refused({...scope, unknown: scope.known}, captures);
  refused({...scope, origin: 'private value'}, captures);
  captures[0].body = captures[0].body.trim();
  refused(scope, captures);
  captures[0].body += '\n';
  captures[3].body = captures[17].body = captures[0].body;
  refused(scope, captures);
});

test('A1 requires a successful known owner control for masked not-found responses', () => {
  const {scope, captures} = fixture();
  const mask = {status: 404, body: '{"error":"not_found"}\n'};
  Object.assign(captures[9], mask);
  Object.assign(captures[23], mask);
  refused(scope, captures);
  const control = captures[9].owner_control = {
    origin: scope.origin, receipt_id: scope.receipt_id, user_id: scope.user_id, status: 101,
    path: captures[9].path, protocol: captures[9].protocol, method: 'GET',
    generation: scope.generation, opened: true
  };
  assert.deepEqual(compareA1Denials(scope, captures).statuses.file_upgrade, {foreign: 404, unknown: 404});
  control.path = captures[23].path;
  refused(scope, captures);
  control.path = captures[9].path;
  captures[23].status = 403;
  captures[23].body = '{"error":"file_transfer_denied"}\n';
  refused(scope, captures);
});

test('A1 brackets every capture with the same foreign login and releases handles on failure', async () => {
  const {scope, captures} = fixture();
  for (const mode of ['ok', 'expired', 'navigated', 'wrong path', 'between']) {
    let count = 0, closed = 0, checks = 0, capturesSeen = 0;
    const page = {async evaluateHandle() {
      count++;
      return {
        async evaluate(check) {
          if (mode === 'navigated') throw Error('private');
          checks++;
          return check(async () => mode !== 'expired' && !(mode === 'between' && checks === 2));
        },
        async dispose() { closed++; }
      };
    }};
    const result = observeA1Denials(page, scope, async (_, {path}) => {
      capturesSeen++;
      return mode === 'wrong path' ? captures[1] : captures.find(row => row.path === path);
    });
    if (mode === 'ok') assert.deepEqual(await result, compareA1Denials(scope, captures));
    else await assert.rejects(result, {message: 'A1 denial comparison failed'});
    assert.equal(count, 1);
    assert.equal(capturesSeen, mode === 'ok' ? 28 : 1);
    assert.equal(closed, count);
  }
});

test('A1 validates route inputs before touching a profile', async () => {
  const {scope} = fixture();
  scope.known.machine = '../invalid';
  let touched = false;
  await assert.rejects(observeA1Denials({evaluateHandle() { touched = true; }}, scope, () => {}),
    {message: 'A1 denial comparison failed'});
  assert.equal(touched, false);
});

test('A1 binds masked owner success to the same generation and transport', () => {
  for (const [index, status, opened] of [[7, 200, false], [8, 201, false], [9, 101, true]]) {
    const {scope, captures} = fixture();
    const row = captures[index];
    const mask = {status: 404, body: '{"error":"not_found"}'};
    Object.assign(row, mask);
    Object.assign(captures[index + 14], mask);
    const owner = {
      origin: scope.origin, receipt_id: scope.receipt_id, user_id: scope.user_id,
      path: row.path, protocol: row.protocol, method: row.method,
      generation: scope.generation, status, opened
    };
    row.owner_control = owner;
    assert.equal(compareA1Denials(scope, captures).stream_opened, false);
    for (const change of [
      {generation: undefined}, {generation: scope.generation - 1},
      {opened: undefined}, {opened: !opened}, {opened: String(opened)}
    ]) {
      row.owner_control = {...owner, ...change};
      refused(scope, captures);
    }
  }
});

test('A1 checks the identity responses and document through the last body read', async () => {
  const {scope, captures} = fixture();
  for (const mode of ['ok', 'controlled', 'wrongURL', 'wrongType', 'takeover', 'navigation', 'relogin']) {
    let count = 0, disposed = 0;
    const location = {origin: scope.origin};
    const serviceWorker = {controller: mode === 'controlled' ? {} : null};
    const sandbox = {location, navigator: {serviceWorker}, AbortSignal,
      async fetch(url) {
        const session = url === scope.origin + '/v1/session';
        if (!session) assert.equal(url, scope.origin + '/v1/projects');
        return {
          status: 200, url: mode === 'wrongURL' ? scope.origin + '/other' : url,
          headers: new Headers({'Content-Type': mode === 'wrongType' ? 'text/plain' : 'application/json'}),
          async json() {
            if (session) return {user: {id: scope.foreign_user_id, platform_admin: false},
              csrf: mode === 'relogin' && count ? 'changed' : 'initial'};
            if (count === captures.length) {
              if (mode === 'takeover') serviceWorker.controller = {};
              if (mode === 'navigation') location.origin = 'https://other.invalid';
            }
            return {projects: [{id: scope.foreign_project_id}]};
          }
        };
      }
    };
    const page = {async evaluateHandle(fn, args) {
      const bound = await runInNewContext('(' + fn.toString() + ')', sandbox)(args);
      return {evaluate: check => check(bound), dispose() { disposed++; }};
    }};
    const result = observeA1Denials(page, scope, async (_, {path}) => {
      count++;
      return captures.find(row => row.path === path);
    });
    if (mode === 'ok') assert.deepEqual(await result, compareA1Denials(scope, captures));
    else await assert.rejects(result, {message: 'A1 denial comparison failed'});
    const early = ['controlled', 'wrongURL', 'wrongType'].includes(mode);
    assert.equal(count, early ? 0 : mode === 'relogin' ? 1 : captures.length, mode);
    assert.equal(disposed, early ? 0 : 1, mode);
  }
});
