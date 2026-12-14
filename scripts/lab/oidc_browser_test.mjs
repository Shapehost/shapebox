import assert from 'node:assert/strict';
import {chmod, mkdtemp, readFile, readdir, rm, stat, writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import test from 'node:test';
import {readFixture, runFixture} from './oidc_browser.mjs';

async function fixture(t) {
  const dir = await mkdtemp(join(tmpdir(), 'oidc-driver-'));
  t.after(() => rm(dir, {recursive: true, force: true}));
  const h = {
    origin: 'https://127.0.0.1:1234', issuer: 'https://127.0.0.1:5678',
    email: 'oidc-browser@example.test', ca_file: join(dir, 'ca.pem'), stop_file: join(dir, 'stop.json'),
  };
  const path = join(dir, 'handoff.json');
  await writeFile(h.ca_file, 'synthetic', {mode: 0o600});
  await writeFile(path, JSON.stringify(h), {mode: 0o600});
  return {dir, h, path};
}

test('OIDC handoff requires distinct canonical loopback TLS origins and private fixture files', async t => {
  const {h, path} = await fixture(t);
  assert.deepEqual(await readFixture(path), h);
  for (const patch of [
    {issuer: h.origin}, {issuer: 'https://example.test:1234'}, {issuer: h.issuer + '?query'},
    {origin: 'http://127.0.0.1:1234'}, {origin: h.origin + '/somewhere'},
    {ca_file: path}, {stop_file: path}, {email: 'other@example.test'},
  ]) {
    await writeFile(path, JSON.stringify({...h, ...patch}));
    await assert.rejects(readFixture(path));
  }
  await writeFile(path, JSON.stringify(h));
  await chmod(h.ca_file, 0o644);
  await assert.rejects(readFixture(path));
});

for (const failure of ['none', 'launch', 'exercise', 'close']) {
  test('OIDC publishes one private receipt after cleanup, failure at ' + failure, async t => {
    const {dir, h} = await fixture(t);
    const calls = [];
    const step = async name => {
      calls.push(name);
      await assert.rejects(stat(h.stop_file), {code: 'ENOENT'});
      if (failure === name) throw new Error('injected');
    };
    const result = runFixture(h, async () => {
      await step('launch');
      return {close: () => step('close')};
    }, () => step('exercise'));
    if (failure === 'none') await result;
    else await assert.rejects(result, /injected/);
    assert.deepEqual(calls, failure === 'launch' ? ['launch'] : ['launch', 'exercise', 'close']);
    const receipt = await readFile(h.stop_file, 'utf8');
    assert.deepEqual(JSON.parse(receipt), {completed: failure === 'none'});
    assert.equal((await stat(h.stop_file)).mode & 0o777, 0o600);
    await assert.rejects(runFixture(h, async () => { throw new Error('late attempt'); }), {code: 'EEXIST'});
    assert.equal(await readFile(h.stop_file, 'utf8'), receipt);
    assert.deepEqual((await readdir(dir)).sort(), ['ca.pem', 'handoff.json', 'stop.json']);
  });
}
