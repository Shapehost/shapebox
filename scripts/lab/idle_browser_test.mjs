import {test} from 'node:test';
import assert from 'node:assert/strict';
import {chmod, mkdtemp, readFile, readdir, rm, symlink, unlink, writeFile, stat} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {checks, readFixture, runFixture, signedOutVisit} from './idle_browser.mjs';

async function fixture(t) {
  const dir = await mkdtemp(join(tmpdir(), 'idle-ui-'));
  t.after(() => rm(dir, {recursive: true, force: true}));
  const path = join(dir, 'handoff.json');
  const h = {
    origin: 'https://127.0.0.1:8123', email: 'operator@example.test', password: 'private-test-value',
    nonce: 'private-test-nonce', project_id: 'p', machines: {running: 'a', user: 'b', max_runtime: 'c'},
    scope: 'CP-only synthetic machine observations; no runtime wake proof',
    required_checks: checks, expected_policy: {version: 1, idle_seconds: 60, max_runtime_seconds: 120},
    completion_file: join(dir, 'complete.json'), ca_file: join(dir, 'ca.pem'),
  };
  const save = patch => writeFile(path, JSON.stringify({...h, ...patch}), {mode: 0o600});
  await save();
  await writeFile(h.ca_file, 'invalid certificate', {mode: 0o600});
  return {dir, path, h, save};
}

test('fixture binds the loopback origin, inputs and exact acceptance contract', async t => {
  const {h, path, save} = await fixture(t);
  assert.deepEqual(await readFixture(path), h);
  const ipv6 = 'https://[::1]:8123';
  await save({origin: ipv6});
  assert.equal((await readFixture(path)).origin, ipv6);
  for (const patch of [
    ...['https://127.0.0.1:0', 'http://127.0.0.1:8123', 'https://127.1:8123', 'https://localhost:8123',
      'https://127.0.0.1:8123/?x', 'https://foo@127.0.0.1:8123', 'https://example.test:8123'].map(origin => ({origin})),
    {ca_file: path}, {completion_file: path}, {nonce: ''}, {scope: 'live'},
    {machines: {...h.machines, user: 'c'}}, {project_id: '../other'},
    {required_checks: checks.slice(1)}, {expected_policy: {...h.expected_policy, idle_seconds: 0}},
  ]) {
    await save(patch);
    await assert.rejects(readFixture(path));
  }
});

test('session probes finish before login and cleanup, refusing live or interrupted sessions', async () => {
  const origin = 'https://127.0.0.1:8123';
  const visit = async (status, error, hidden) => {
    const order = [];
    const page = {
      waitForResponse(url) {
        assert.equal(url, origin + '/v1/session');
        order.push('listen');
        return {status: () => status, finished: async () => { order.push('finished'); return error; }};
      },
      locator(name) {
        if (name === '#auth-form') return {waitFor: async () => order.push('form')};
        assert.equal(name, '#workspace');
        return {isHidden: async () => hidden};
      },
    };
    await signedOutVisit(page, origin, () => order.push('navigate'));
    return order;
  };
  assert.deepEqual(await visit(401, null, true), ['listen', 'navigate', 'finished', 'form']);
  await assert.rejects(visit(200, null, true));
  await assert.rejects(visit(401, Error('interrupted'), true));
  await assert.rejects(visit(401, null, false));
});

test('rejects shared paths and symlinked CA files', async t => {
  const {dir, path, h} = await fixture(t);
  for (const target of [dir, path, h.ca_file]) {
    const mode = target === dir ? 0o700 : 0o600;
    await chmod(target, mode | 0o040);
    await assert.rejects(readFixture(path));
    await chmod(target, mode);
  }
  await unlink(h.ca_file);
  await symlink(path, h.ca_file);
  await assert.rejects(readFixture(path));
});

for (const failure of ['exercise', 'close', 'none']) {
  test('receipt follows browser cleanup with ' + failure + ' failure', async t => {
    const {dir, h} = await fixture(t);
    const order = [];
    const run = runFixture(h, async () => ({
      async close() {
        order.push('close');
        await assert.rejects(stat(h.completion_file), {code: 'ENOENT'});
        if (failure === 'close') throw Error('close');
      },
    }), async () => {
      order.push('exercise');
      if (failure === 'exercise') throw Error('exercise');
    });
    if (failure === 'none') await run;
    else await assert.rejects(run, {message: failure});
    assert.deepEqual(order, ['exercise', 'close']);
    assert.equal((await stat(h.completion_file)).mode & 0o777, 0o600);
    const raw = await readFile(h.completion_file, 'utf8');
    assert.deepEqual(JSON.parse(raw), {nonce: h.nonce, checks: Object.fromEntries(checks.map(k => [k, failure === 'none']))});
    await assert.rejects(runFixture(h, async () => ({close() {}}), async () => {}), {code: 'EEXIST'});
    assert.equal(await readFile(h.completion_file, 'utf8'), raw);
    assert.deepEqual((await readdir(dir)).sort(), ['ca.pem', 'complete.json', 'handoff.json']);
  });
}

test('launch failure signals Go to clean up and omits private details', async t => {
  const {path, h} = await fixture(t);
  const driver = fileURLToPath(new URL('./idle_browser.mjs', import.meta.url));
  const result = spawnSync(process.execPath, [driver, '--handoff', path, '--playwright', h.ca_file], {encoding: 'utf8'});
  assert.equal(result.status, 1);
  assert.equal(result.stdout, '');
  assert.equal(result.stderr, 'Idle browser acceptance failed during launch. Private details suppressed.\n');
  const receipt = JSON.parse(await readFile(h.completion_file));
  assert.equal(receipt.nonce, h.nonce);
  assert.deepEqual(receipt.checks, Object.fromEntries(checks.map(k => [k, false])));
});
