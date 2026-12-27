#!/usr/bin/env node
// Companion to TestAccountRecoveryBrowserFixture. Only its synthetic users
// and private, nonce-bound loopback PostgreSQL schema are accepted.
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {createHash, X509Certificate} from 'node:crypto';
import {readFile} from 'node:fs/promises';
import {dirname, isAbsolute, join, resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
import {runBrowserChecks} from './browser_checks.mjs';
import {loadBrowser, privatePath} from './snapshot_recovery_browser.mjs';

export const checks = Object.freeze([
  'password_changed', 'all_sessions_signed_out', 'old_password_denied',
  'new_password_login', 'local_recovery_completed', 'intermediate_password_denied',
  'recovered_password_login', 'other_user_preserved', 'mobile', 'console_clean',
]);

export async function readFixture(path) {
  const dir = dirname(path);
  assert.equal(path, join(dir, 'handoff.json'));
  await privatePath(dir, true);
  await privatePath(path);
  const h = JSON.parse(await readFile(path, 'utf8'));
  const origin = new URL(h.origin);
  assert.equal(h.origin, origin.origin);
  assert(origin.protocol === 'https:' && ['127.0.0.1', '[::1]'].includes(origin.hostname) && origin.port);
  assert.equal(h.email, 'account-admin@example.test');
  assert.equal(h.other_email, 'account-other@example.test');
  assert.deepEqual(h.required_checks, checks);
  const values = [h.nonce, h.old_password, h.new_password, h.recovered_password];
  assert(values.every(value => typeof value === 'string' && /^[A-Za-z0-9_-]{43}$/.test(value)));
  assert(new Set(values).size === values.length && h.other_password === h.old_password);
  assert.equal(h.completion_file, join(dir, 'complete.json'));
  for (const [file, name] of [[h.ca_file, 'ca.pem'], [h.config_file, 'server.json'], [h.password_file, 'recovered-password']]) {
    assert.equal(file, join(dir, name));
    await privatePath(file);
  }
  assert(await readFile(h.password_file, 'utf8') === h.recovered_password);
  const config = JSON.parse(await readFile(h.config_file, 'utf8'));
  assert.equal(config.external_origin, h.origin);
  assert.equal(config.database_url_file, join(dir, 'database.url'));
  await privatePath(config.database_url_file);
  const db = new URL(await readFile(config.database_url_file, 'utf8'));
  assert(['postgres:', 'postgresql:'].includes(db.protocol));
  assert(['127.0.0.1', 'localhost', '[::1]'].includes(db.hostname) && db.pathname === '/shapebox_test');
  for (const key of db.searchParams.keys()) assert(['sslmode', 'application_name', 'search_path'].includes(key));
  const schema = 'account_browser_' + Buffer.from(h.nonce.slice(0, 12)).toString('hex');
  assert.deepEqual(db.searchParams.getAll('search_path'), [schema]);
  return h;
}

let stage = 'handoff';
async function exercise(browser, h, cli) {
  let clean = true;
  async function open() {
    const context = await browser.newContext({serviceWorkers: 'block', viewport: {width: 390, height: 844}});
    await context.route('**/*', route => {
      if (new URL(route.request().url()).origin === h.origin) return route.continue();
      clean = false;
      return route.abort();
    });
    const page = await context.newPage();
    page.setDefaultTimeout(10000);
    page.on('pageerror', () => { clean = false; });
    page.on('console', message => {
      if (message.type() !== 'error') return;
      if (![h.origin + '/v1/session', h.origin + '/v1/login'].includes(message.location().url) ||
          !message.text().startsWith('Failed to load resource: the server responded with a status of 401')) clean = false;
    });
    await visit(page, 401);
    return page;
  }
  async function visit(page, expected) {
    const [session] = await Promise.all([page.waitForResponse(h.origin + '/v1/session'), page.goto(h.origin + '/login')]);
    assert.equal(session.status(), expected);
    await page.locator(expected === 401 ? '#auth-form' : '#workspace').waitFor();
  }
  async function login(page, email, password, expected = 200) {
    await page.locator('#email').fill(email);
    await page.locator('#password').fill(password);
    const [reply] = await Promise.all([page.waitForResponse(h.origin + '/v1/login'), page.locator('#submit').click()]);
    assert.equal(reply.status(), expected);
    if (expected === 401) {
      await page.locator('#message').filter({hasText: 'The email or password was not accepted'}).waitFor();
      return;
    }
    await page.locator('#identity').filter({hasText: email}).waitFor();
    await page.locator('#projects li').first().waitFor();
    // The dashboard loads admin inventory after projects. Finish that request before revoking sessions.
    if (email === h.email) await page.locator('#nodes-message').filter({hasText: 'No hosts have enrolled.'}).waitFor();
  }

  stage = 'initial logins';
  const admin = await open(), second = await open(), other = await open();
  await login(admin, h.email, h.old_password);
  await login(second, h.email, h.old_password);
  await login(other, h.other_email, h.other_password);
  stage = 'mobile password change';
  await admin.locator('#workspace summary').click();
  for (const id of ['account-current', 'account-new', 'account-confirm', 'account-change']) {
    const el = admin.locator('#' + id);
    await el.waitFor();
    assert(await el.evaluate(node => node.getBoundingClientRect().left >= 0 && node.getBoundingClientRect().right <= innerWidth));
    if (id !== 'account-change') await el.fill(id === 'account-current' ? h.old_password : h.new_password);
  }
  assert(await admin.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  const [reply] = await Promise.all([
    admin.waitForResponse(h.origin + '/v1/account/password'), admin.locator('#account-change').click(),
  ]);
  assert.equal(reply.status(), 204);
  await admin.locator('#message').filter({hasText: 'Password changed. All sessions were signed out.'}).waitFor();
  await admin.locator('#auth-form').waitFor();
  stage = 'self-service sign-out';
  await visit(admin, 401);
  await visit(second, 401);
  await visit(other, 200);
  await login(admin, h.email, h.old_password, 401);
  await login(admin, h.email, h.new_password);
  stage = 'fixture CLI recovery';
  const result = spawnSync(cli, ['auth', 'recover', '--config', h.config_file, '--email', h.email, '--password-stdin'], {
    env: {}, input: await readFile(h.password_file), stdio: ['pipe', 'ignore', 'ignore'], timeout: 15000,
  });
  assert.equal(result.status, 0);
  stage = 'recovered login';
  await visit(admin, 401);
  await login(admin, h.email, h.new_password, 401);
  await login(admin, h.email, h.recovered_password);
  await visit(other, 200);
  await other.locator('#identity').filter({hasText: h.other_email}).waitFor();
  stage = 'console and cleanup';
  for (const page of [admin, second, other]) await page.context().close();
  assert(clean);
}

async function main(args) {
  const [flag, path, command, cli, option, module] = args;
  assert(flag === '--handoff' && command === '--cli' && isAbsolute(cli));
  assert(args.length === 4 || (args.length === 6 && option === '--playwright' && isAbsolute(module)));
  const h = await readFixture(path);
  stage = 'launch';
  await runBrowserChecks(h, checks, async () => {
    const {chromium} = await loadBrowser(module);
    const cert = new X509Certificate(await readFile(h.ca_file));
    const pin = createHash('sha256').update(cert.publicKey.export({type: 'spki', format: 'der'})).digest('base64');
    return chromium.launch({headless: true, args: ['--ignore-certificate-errors-spki-list=' + pin]});
  }, browser => exercise(browser, h, cli));
  console.log('Account recovery browser checks passed. Verify fixture-result.json after the Go test exits.');
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  main(process.argv.slice(2)).catch(() => {
    console.error('Account recovery browser acceptance failed during ' + stage + '. Private details suppressed.');
    process.exitCode = 1;
  });
}
