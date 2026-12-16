import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {measureCanvasFPS} from './m0_canvas_fps.mjs';
import {loadBrowser} from './snapshot_recovery_browser.mjs';

test('reject unbounded durations before opening the page', async () => {
  for (const ms of [0, 999, 1000.5, 60001, Infinity, '1000']) {
    await assert.rejects(measureCanvasFPS(null, ms), /milliseconds/);
  }
});

test('measure synthetic noVNC flips in Chromium and stop capture on replacement', {timeout: 30000}, async t => {
  const {chromium} = await loadBrowser(process.env.SHAPEBOX_PLAYWRIGHT_MODULE);
  const browser = await chromium.launch({headless: true});
  t.after(() => browser.close());
  const page = await browser.newPage({offline: true});
  const base = new URL('../../internal/httpapi/vendor/novnc/core/', import.meta.url);
  const modules = new Set(['display.js', 'base64.js', 'util/logging.js', 'util/int.js']);
  await page.route('**/*', async route => {
    const path = new URL(route.request().url()).pathname.slice(1);
    if (!path) return route.fulfill({contentType: 'text/html', body: '<div id="desktop-screen"><canvas width="320" height="200"></canvas></div>'});
    if (!modules.has(path)) return route.abort();
    return route.fulfill({contentType: 'text/javascript', body: await readFile(new URL(path, base))});
  });
  await page.goto('https://canvas.invalid/');
  await page.evaluate(async () => {
    const {default: Display} = await import('/display.js');
    const canvas = document.querySelector('canvas'), display = new Display(canvas);
    display.resize(320, 200);
    const capture = canvas.captureStream.bind(canvas);
    canvas.captureStream = () => {
      const stream = capture();
      window.track = stream.getVideoTracks()[0];
      // A new track on an already captured canvas can wait for damage.
      // Issue a single startup flip before the idle measurement.
      requestAnimationFrame(() => {
        display.fillRect(0, 0, 320, 200, [0, 0, 0]);
        display.flip();
      });
      return stream;
    };
    let i = 0;
    window.timer = setInterval(() => {
      display.fillRect(0, 0, 320, 200, [++i % 256, 50, 90]);
      display.flip();
    }, 40);
  });
  const result = await measureCanvasFPS(page, 1000);
  t.diagnostic(JSON.stringify(result));
  assert.equal(result.schema, 'm0-canvas-capture/v1');
  assert.equal(result.width, 320);
  assert.equal(result.height, 200);
  assert(result.callbacks > 0 && result.presented_frames >= result.callbacks);
  assert.equal(result.capture_fps, result.presented_frames * 1000 / result.elapsed_ms);
  assert.equal(await page.evaluate(() => window.track.readyState), 'ended');
  await page.evaluate(() => {
    clearInterval(window.timer);
  });
  // Animation callbacks continue on an idle page. They must not count as
  // fresh canvas submissions after the static initial capture.
  const idle = await measureCanvasFPS(page, 1000);
  assert.equal(idle.presented_frames, 0);
  assert.equal(idle.capture_fps, 0);
  assert.equal(await page.evaluate(() => window.track.readyState), 'ended');
  await page.evaluate(() => { window.track = null; });
  const interrupted = assert.rejects(measureCanvasFPS(page, 1000), /interrupted/);
  await page.waitForFunction(() => window.track?.readyState === 'live');
  await page.evaluate(() => document.querySelector('canvas').replaceWith(document.createElement('canvas')));
  await interrupted;
  assert.equal(await page.evaluate(() => window.track.readyState), 'ended');
});
