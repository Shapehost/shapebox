// Companion to grafana_dashboard_smoke.py. The only argument is the local fixture port.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {setTimeout as delay} from 'node:timers/promises';

const {chromium} = await import(process.env.SHAPEBOX_PLAYWRIGHT_MODULE);
const origin = 'http://127.0.0.1:' + Number(process.argv[2]);

async function check(browser, name) {
  const file = new URL(`../../packaging/grafana/${name}.json`, import.meta.url);
  const dashboard = JSON.parse(fs.readFileSync(file, 'utf8'));
  const panels = dashboard.panels.filter(p => p.type !== 'row');
  const targets = new Map(panels.flatMap(p => p.targets.map(t => [p.id + t.refId, t.expr])));
  assert.equal(new Set(panels.map(p => p.title)).size, panels.length);
  assert.equal(targets.size, panels.reduce((sum, p) => sum + p.targets.length, 0));
  const page = await browser.newPage({viewport: {width: 1600, height: 8000}, serviceWorkers: 'block'});
  const errors = [];
  const received = new Set();
  await page.route('**/*', route => {
    if (new URL(route.request().url()).origin === origin) return route.continue();
    errors.push('nonlocal request');
    return route.abort();
  });
  page.on('pageerror', err => errors.push(err.message));
  page.on('response', async response => {
    if (new URL(response.url()).pathname !== '/api/ds/query') return;
    try {
      const {results} = await response.json();
      for (const q of response.request().postDataJSON().queries) {
        const expected = targets.get(q.requestId);
        assert.equal(q.datasource.uid, 'fixture');
        assert.equal(q.expr, expected.replaceAll('$instance', '.*'));
        const result = results[q.refId];
        assert.equal(result.status, 200);
        assert.ok(result.frames.some(f => f.schema.fields.some((field, i) =>
          field.type === 'number' && f.data.values[i].some(Number.isFinite))),
          `No numeric data for ${q.requestId}`);
        received.add(q.requestId);
      }
    } catch (error) {
      errors.push(error.message);
    }
  });
  try {
    await page.goto(`${origin}/d/${dashboard.uid}/${name}?from=now-2m&to=now&var-datasource=fixture&var-instance=All`);
    const deadline = Date.now() + 30000;
    while (!errors.length && received.size !== targets.size && Date.now() < deadline) await delay(100);
    assert.deepEqual(errors, []);
    assert.deepEqual(received, new Set(targets.keys()));
    // A tall viewport keeps all the dashboard rows in Grafana's render window.
    await page.waitForFunction(expected => expected.every(({title, type}) => {
      const header = [...document.querySelectorAll('section h2')].find(h => h.textContent === title);
      const panel = header?.closest('section');
      if (!panel?.offsetHeight || !panel.offsetWidth || /No data|Query error/.test(panel.innerText)) return false;
      if (type === 'timeseries') {
        const canvas = panel.querySelector('canvas');
        return canvas?.width > 0 && canvas.height > 0;
      }
      if (type === 'table') return !!panel.querySelector('table, [role=table], [role=grid]');
      return type === 'stat' && /\d/.test(panel.innerText.replace(title, ''));
    }), panels.map(({title, type}) => ({title, type})), {timeout: 15000});
    assert.deepEqual(errors, []);
    console.log(`${dashboard.uid} rendered ${panels.length} panels with data from ${received.size} queries`);
  } finally {
    await page.close();
  }
}

const browser = await chromium.launch({args: ['--disable-background-networking', '--disable-component-update', '--disable-sync']});
try {
  console.log(`Chromium ${browser.version()}`);
  for (const name of ['control-plane', 'node-agent', 'backup']) await check(browser, name);
} finally {
  await browser.close();
}
