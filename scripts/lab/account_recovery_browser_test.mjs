import {test} from 'node:test';
import assert from 'node:assert/strict';
import {chmod, mkdtemp, readFile, rm, symlink, unlink, writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {checks, readFixture} from './account_recovery_browser.mjs';

async function fixture(t) {
  const dir = await mkdtemp(join(tmpdir(), 'account-ui-'));
  t.after(() => rm(dir, {recursive: true, force: true}));
  const path = join(dir, 'handoff.json');
  const h = {
    origin: 'https://127.0.0.1:8123', email: 'account-admin@example.test', other_email: 'account-other@example.test',
    nonce: 'a'.repeat(43), old_password: 'b'.repeat(43), other_password: 'b'.repeat(43),
    new_password: 'c'.repeat(43), recovered_password: 'd'.repeat(43), required_checks: checks,
    completion_file: join(dir, 'complete.json'), ca_file: join(dir, 'ca.pem'),
    config_file: join(dir, 'server.json'), password_file: join(dir, 'recovered-password'),
  };
  const db = join(dir, 'database.url');
  const dsn = 'postgres://127.0.0.1/shapebox_test?sslmode=disable&search_path=account_browser_' + '61'.repeat(12);
  const write = (target, value) => writeFile(target, value, {mode: 0o600});
  const save = patch => write(path, JSON.stringify({...h, ...patch}));
  await save();
  await write(h.ca_file, 'invalid certificate');
  await write(h.config_file, JSON.stringify({external_origin: h.origin, database_url_file: db}));
  await write(h.password_file, h.recovered_password);
  await write(db, dsn);
  return {dir, path, h, save, db, dsn};
}

test('accepts only synthetic account fixture identities, files and checks', async t => {
  const {h, path, save} = await fixture(t);
  assert.deepEqual(await readFixture(path), h);
  for (const patch of [
    {origin: 'https://example.test:8123'}, {origin: 'http://127.0.0.1:8123'}, {origin: 'https://127.0.0.1:8124'},
    {email: h.other_email}, {other_email: h.email}, {other_password: h.new_password}, {new_password: h.old_password},
    {nonce: ''}, {required_checks: checks.slice(1)}, {recovered_password: 'e'.repeat(43)},
    {config_file: path}, {completion_file: path}, {ca_file: path}, {password_file: path},
  ]) {
    await save(patch);
    await assert.rejects(readFixture(path));
  }
});

test('rejects external, ambiguous and unrelated database targets', async t => {
  const {db, dsn, path} = await fixture(t);
  for (const value of [
    dsn.replace('127.0.0.1', 'example.test'), dsn.replace('shapebox_test', 'other'),
    dsn.replace('61', '62'), dsn + '&search_path=public', dsn + '&host=example.test',
    dsn + '&dbname=other', dsn + '&options=custom', 'host=localhost dbname=shapebox_test',
  ]) {
    await writeFile(db, value);
    await assert.rejects(readFixture(path));
  }
});

test('requires owner-only paths and refuses linked database files', async t => {
  const {dir, path, h, db} = await fixture(t);
  for (const file of [dir, path, h.ca_file, h.password_file, h.config_file, db]) {
    const mode = dir === file ? 0o700 : 0o600;
    await chmod(file, mode | 0o040);
    await assert.rejects(readFixture(path));
    await chmod(file, mode);
  }
  await unlink(db);
  await symlink(path, db);
  await assert.rejects(readFixture(path));
});

test('launch failure signals Go to clean up and omits private details', async t => {
  const {path, h} = await fixture(t);
  const driver = fileURLToPath(new URL('./account_recovery_browser.mjs', import.meta.url));
  const result = spawnSync(process.execPath, [driver, '--handoff', path, '--cli', path, '--playwright', h.ca_file], {encoding: 'utf8'});
  assert.equal(result.status, 1);
  assert.equal(result.stdout, '');
  assert.equal(result.stderr, 'Account recovery browser acceptance failed during launch. Private details suppressed.\n');
  const receipt = JSON.parse(await readFile(h.completion_file));
  assert.equal(receipt.nonce, h.nonce);
  assert.deepEqual(receipt.checks, Object.fromEntries(checks.map(k => [k, false])));
});
