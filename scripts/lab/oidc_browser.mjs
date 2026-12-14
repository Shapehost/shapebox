#!/usr/bin/env node
// Companion to TestOIDCBrowserFixture. No local password or real provider required.
import assert from 'node:assert/strict';
import {createHash, randomUUID, X509Certificate} from 'node:crypto';
import {link, readFile, unlink, writeFile} from 'node:fs/promises';
import {dirname, isAbsolute, join, resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
import {loadBrowser, privatePath} from './snapshot_recovery_browser.mjs';

export async function readFixture(path) {
  const dir = dirname(path);
  assert.equal(path, join(dir, 'handoff.json'));
  await privatePath(dir, true);
  await privatePath(path);
  const h = JSON.parse(await readFile(path, 'utf8'));
  for (const value of [h.origin, h.issuer]) {
    const url = new URL(value);
    assert.equal(value, url.origin);
    assert(url.protocol === 'https:' && ['127.0.0.1', '[::1]'].includes(url.hostname) && url.port);
  }
  assert.notEqual(h.origin, h.issuer);
  assert.equal(h.email, 'oidc-browser@example.test');
  assert.equal(h.ca_file, join(dir, 'ca.pem'));
  assert.equal(h.stop_file, join(dir, 'stop.json'));
  await privatePath(h.ca_file);
  return h;
}

// Go polls for a complete receipt. Never replace a prior result or report
// success until Chromium has closed, even if the assertions all passed.
export async function runFixture(h, launch, exercise = exerciseDashboard) {
  let completed = false;
  try {
    const browser = await launch();
    try {
      await exercise(browser, h);
    } finally {
      await browser.close();
    }
    completed = true;
  } finally {
    const tmp = h.stop_file + '.' + randomUUID();
    await writeFile(tmp, JSON.stringify({completed}), {flag: 'wx', mode: 0o600});
    try {
      await link(tmp, h.stop_file);
    } finally {
      await unlink(tmp);
    }
  }
}

let stage = 'handoff';
async function exerciseDashboard(browser, h) {
  stage = 'context';
  const context = await browser.newContext({serviceWorkers: 'block', viewport: {width: 1280, height: 900}});
  let clean = true;
  const allowed = url => [h.origin, h.issuer].includes(new URL(url).origin);
  await context.route('**/*', route => {
    if (allowed(route.request().url())) return route.continue();
    clean = false;
    return route.abort();
  });
  context.on('request', request => { if (!allowed(request.url())) clean = false; });
  const page = await context.newPage();
  page.setDefaultTimeout(10000);
  page.on('pageerror', () => { clean = false; });

  const withSession = async (action, expected) => {
    const [session] = await Promise.all([page.waitForResponse(h.origin + '/v1/session'), action()]);
    assert.equal(session.status(), expected);
    if (expected === 200) {
      assert.equal((await session.json()).user.email, h.email);
      await page.locator('#workspace').waitFor();
      assert.equal(await page.locator('#identity').innerText(), h.email);
      await page.locator('#projects').getByText('OIDC browser lab', {exact: true}).waitFor();
    } else {
      await page.locator('#oidc-login').waitFor();
      assert(await page.locator('#workspace').isHidden());
    }
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth));
  };

  stage = 'login';
  await withSession(() => page.goto(h.origin + '/login'), 401);
  await page.locator('#oidc-login').click();
  stage = 'issuer';
  const consent = page.getByRole('button', {name: 'Continue as test operator', exact: true});
  await consent.waitFor();
  const url = new URL(page.url());
  assert.equal(url.origin, h.issuer);
  assert.equal(url.pathname, '/authorize');
  assert.equal(url.searchParams.get('redirect_uri'), h.origin + '/v1/oidc/callback');
  stage = 'callback';
  await withSession(() => consent.click(), 200);
  assert.equal(page.url(), h.origin + '/');
  stage = 'mobile_reload';
  await page.setViewportSize({width: 390, height: 844});
  await withSession(() => page.reload(), 200);
  stage = 'logout';
  await withSession(async () => {
    const [logout] = await Promise.all([
      page.waitForResponse(r => r.url() === h.origin + '/v1/logout' && r.request().method() === 'POST'),
      page.locator('#logout').click(),
    ]);
    assert.equal(logout.status(), 204);
  }, 401);
  assert.equal(page.url(), h.origin + '/login');
  stage = 'cleanup';
  await context.close();
  assert(clean);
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
  console.log('OIDC browser checks passed. Verify fixture-result.json after the Go test exits.');
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  main(process.argv.slice(2)).catch(() => {
    console.error('OIDC browser acceptance failed during ' + stage + '. Private details suppressed.');
    process.exitCode = 1;
  });
}
