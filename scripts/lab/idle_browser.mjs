#!/usr/bin/env node
// Companion to TestIdleBrowserFixture. No node, guest or real wake is involved.
import {runBrowserChecks} from './browser_checks.mjs';
import assert from 'node:assert/strict';
import {createHash, X509Certificate} from 'node:crypto';
import {readFile} from 'node:fs/promises';
import {dirname, isAbsolute, join, resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
import {loadBrowser, privatePath} from './snapshot_recovery_browser.mjs';

export const checks = Object.freeze([
  'policy_saved', 'lease_acquired_renewed_released', 'readable_deadlines',
  'user_resume_required', 'max_resume_required', 'desktop', 'mobile',
  'session_teardown', 'console_clean',
]);

export async function readFixture(path) {
  const dir = dirname(path);
  assert.equal(path, join(dir, 'handoff.json'));
  await privatePath(dir, true);
  await privatePath(path);
  const h = JSON.parse(await readFile(path, 'utf8'));
  const origin = new URL(h.origin);
  assert.equal(h.origin, origin.origin);
  assert(origin.protocol === 'https:' && ['127.0.0.1', '[::1]'].includes(origin.hostname) && Number(origin.port) > 0);
  assert.equal(h.completion_file, join(dir, 'complete.json'));
  assert.equal(h.ca_file, join(dir, 'ca.pem'));
  await privatePath(h.ca_file);
  assert.equal(h.scope, 'CP-only synthetic machine observations; no runtime wake proof');
  assert.deepEqual(h.required_checks, checks);
  assert.deepEqual(h.expected_policy, {version: 1, idle_seconds: 60, max_runtime_seconds: 120});
  for (const field of [h.email, h.password, h.nonce]) assert(typeof field === 'string' && field.length);
  const ids = [h.machines.running, h.machines.user, h.machines.max_runtime];
  for (const id of [h.project_id, ...ids]) assert.match(id, /^[a-zA-Z0-9_-]+$/);
  assert.equal(new Set(ids).size, ids.length);
  return h;
}

export function runFixture(h, launch, exercise = exerciseDashboard) {
  return runBrowserChecks(h, checks, launch, exercise);
}

// The dashboard probes the session asynchronously on both visits to /login.
// Finish each probe before entering credentials or closing the context.
export async function signedOutVisit(page, origin, navigate) {
  const [session] = await Promise.all([page.waitForResponse(origin + '/v1/session'), navigate()]);
  assert.equal(session.status(), 401);
  assert.equal(await session.finished(), null);
  await page.locator('#auth-form').waitFor();
  assert(await page.locator('#workspace').isHidden());
}

let stage = 'handoff';
async function exerciseDashboard(browser, h) {
  stage = 'context';
  const context = await browser.newContext({serviceWorkers: 'block', viewport: {width: 1440, height: 900}});
  let clean = true;
  await context.route('**/*', route => {
    if (new URL(route.request().url()).origin === h.origin) return route.continue();
    clean = false;
    return route.abort();
  });
  const page = await context.newPage();
  page.setDefaultTimeout(10000);
  const base = h.origin + '/v1/projects/' + h.project_id + '/machines/';
  const running = base + h.machines.running;
  const refused = [h.machines.user, h.machines.max_runtime].map(id => base + id + '/terminals');
  page.on('pageerror', () => { clean = false; });
  page.on('console', message => {
    if (message.type() !== 'error') return;
    const url = message.location().url;
    const expected = url === h.origin + '/v1/session' ? 401 : refused.includes(url) ? 409 : null;
    if (!expected || !message.text().startsWith('Failed to load resource: the server responded with a status of ' + expected)) clean = false;
  });
  const button = (root, name) => root.getByRole('button', {name, exact: true});
  const machine = id => page.locator('#machine-list li').filter({has: page.getByText(id, {exact: true})});
  async function post(control, url, status = 200) {
    const [response] = await Promise.all([
      page.waitForResponse(r => r.url() === url && r.request().method() === 'POST'),
      control.click(),
    ]);
    assert.equal(response.status(), status);
    if (status !== 204) return response.json();
  }

  stage = 'login';
  await signedOutVisit(page, h.origin, () => page.goto(h.origin + '/login'));
  await page.locator('#email').fill(h.email);
  await page.locator('#password').fill(h.password);
  await page.locator('#submit').click();
  await page.locator('#workspace').waitFor();
  await page.locator('#project-select').selectOption(h.project_id);
  stage = 'policy';
  await button(machine(h.machines.running), 'Idle and wake').click();
  const panel = page.locator('#machine-area section.panel');
  await panel.getByText(/^Status refresh/).waitFor();
  await panel.getByLabel(/^Idle seconds/).fill('60');
  await panel.getByLabel(/^Maximum running interval seconds/).fill('120');
  const policy = await post(button(panel, 'Save policy'), running + '/idle-policy');
  assert.deepEqual(policy.policy, h.expected_policy);
  await panel.getByText('Change accepted.').waitFor();
  for (const [width, height] of [[1440, 900], [390, 844]]) {
    stage = width === 390 ? 'mobile' : 'desktop';
    await page.setViewportSize({width, height});
    for (const [label, stamp] of [['Idle deadline', policy.idle_deadline], ['Maximum runtime deadline', policy.max_runtime_deadline]]) {
      assert(Number.isFinite(Date.parse(stamp)));
      const value = panel.getByText(label, {exact: true}).locator('+ dd');
      await value.waitFor();
      assert.equal(await value.innerText(), await page.evaluate(t => new Date(t).toLocaleString(), stamp));
      assert(await value.evaluate(el => el.getBoundingClientRect().right <= innerWidth && el.getBoundingClientRect().left >= 0));
    }
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  }

  stage = 'acquire';
  const leases = running + '/keepalive-leases';
  const lease = await post(button(panel, 'Acquire keepalive'), leases);
  assert.equal(lease.machine_id, h.machines.running);
  assert.match(lease.id, /^[a-zA-Z0-9_-]+$/);
  stage = 'renew';
  await button(panel, 'Renew').waitFor();
  await panel.getByLabel(/^Keepalive seconds/).fill('90');
  const renewed = await post(button(panel, 'Renew'), leases + '/' + lease.id + '/renew');
  assert.equal(renewed.id, lease.id);
  assert(Date.parse(renewed.expires_at) > Date.parse(lease.expires_at));
  const expires = await page.evaluate(t => new Date(t).toLocaleString(), renewed.expires_at);
  await panel.getByText('Keepalive ' + lease.id.slice(0, 8) + ' · expires ' + expires).waitFor();
  stage = 'release';
  const released = await post(button(panel, 'Release'), leases + '/' + lease.id + '/release');
  assert.equal(released.id, lease.id);
  assert(Number.isFinite(Date.parse(released.released_at)));
  await panel.getByText('No active keepalive leases.').waitFor();

  for (const key of ['user', 'max_runtime']) {
    stage = key;
    const id = h.machines[key];
    await button(machine(id), 'Wake for terminal').click();
    await page.locator('#terminal-target').filter({hasText: id}).waitFor();
    const denial = await post(page.locator('#terminal-new'), base + id + '/terminals', 409);
    assert.equal(denial.error, 'resume_required');
    await page.locator('#terminal-status').filter({hasText: 'Resume required.'}).waitFor();
    await page.locator('#terminal-dismiss').click();
  }
  stage = 'logout';
  await signedOutVisit(page, h.origin, () => post(page.locator('#logout'), h.origin + '/v1/logout', 204));
  stage = 'console';
  await context.close();
  assert(clean);
  stage = 'cleanup';
}

async function main(args) {
  const [flag, path, option, module] = args;
  assert(flag === '--handoff' && (args.length === 2 || (args.length === 4 && option === '--playwright' && isAbsolute(module))));
  const h = await readFixture(path);
  stage = 'launch';
  await runFixture(h, async () => {
    const {chromium} = await loadBrowser(module);
    const cert = new X509Certificate(await readFile(h.ca_file));
    const pin = createHash('sha256').update(cert.publicKey.export({type: 'spki', format: 'der'})).digest('base64');
    return chromium.launch({headless: true, args: ['--ignore-certificate-errors-spki-list=' + pin]});
  });
  console.log('Idle browser checks passed. Verify fixture-result.json after the Go test exits.');
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  main(process.argv.slice(2)).catch(() => {
    console.error('Idle browser acceptance failed during ' + stage + '. Private details suppressed.');
    process.exitCode = 1;
  });
}
