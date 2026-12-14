// Dedicated BRW-27 evidence adapter. The ordinary W1 executor never imports it.
// Keep the original receipts unchanged. Only a reviewer can credit navigation.
import assert from 'node:assert/strict';
import {createHash, randomBytes} from 'node:crypto';
import {writeFile} from 'node:fs/promises';
import {dirname, join} from 'node:path';
import {BrowserAdapter, privateFile} from './persistent_workflow_browser.mjs';

const image = 'cold-firefox.png';
const record = 'cold-firefox.json';

export class ColdNavigationAdapter extends BrowserAdapter {
  async desktopControl(page, q, checks) {
    if (q.phase !== 'cold_restart') return super.desktopControl(page, q, checks);
    assert(!this.navigation && this.previous?.phase === 'initial');
    assert(q.generation > this.previous.generation && checks.lifecycle_stream_closed &&
      checks.stale_generation_refused, 'cold restart evidence required');
    // phase() has validated identity, immutable binding, nonce and private paths.
    // The fragment is a visual challenge independent of any workflow identifier.
    const n = this.navigation = {
      url: 'https://www.kernel.org/#' + randomBytes(8).toString('hex'),
      directory: dirname(q.receipt_path), page,
    };
    const control = await super.desktopControl(page, q, checks);
    assert(n.launched && checks.firefox_launched, 'cold Firefox command missing');
    n.index = control.index;
    n.ready = performance.now();
    return control;
  }

  async connectDesktop(page, q, mode, released = null) {
    const control = await super.connectDesktop(page, q, mode, released);
    const n = this.navigation;
    if (n && mode === 'control') {
      assert(page === n.page && !n.original);
      // A new document can reuse the same socket index and attach URL.
      // Keep the original browser object through the renewal check.
      n.original = await page.evaluateHandle(({index, url, openedAt}) => {
        const stream = window.__workflowSockets[index];
        if (!stream?.opened || stream.closed || stream.url !== url || stream.openedAt !== openedAt)
          throw Error('original cold control stream required');
        return stream.socket;
      }, control);
    }
    return control;
  }

  async typeDesktop(page, lines, delay) {
    const n = this.navigation;
    if (n && this.step === 'desktop_firefox') {
      assert(page === n.page && !n.launched);
      assert.deepEqual(lines, ['nohup firefox about:blank >/dev/null 2>&1 &']);
      n.launched = true;
      lines = [`nohup firefox --new-window '${n.url}' >/dev/null 2>&1 &`];
    }
    return super.typeDesktop(page, lines, delay);
  }

  // The first currentDesktop check in desktop_renewal is immediately before
  // disconnect. A reconnect must never stand in for the original control stream.
  async currentDesktop(page) {
    const socket = await super.currentDesktop(page);
    const n = this.navigation;
    if (!n || this.stage !== 'desktop_renewal' || n.png) return socket;
    this.live();
    const elapsed = Math.floor(performance.now() - n.ready);
    assert(page === n.page && socket && socket.index === n.index && elapsed >= 40000,
      'renewed cold control stream required');
    const data = await page.evaluate(({index, original}) => {
      const current = window.__workflowSockets[index];
      const canvas = document.querySelector('#desktop-screen canvas');
      if (!current || current.closed || current.socket !== original || current.socket.readyState !== WebSocket.OPEN ||
          canvas?.width !== 1280 || canvas.height !== 800) return null;
      return canvas.toDataURL('image/png');
    }, {index: n.index, original: n.original});
    this.live();
    const prefix = 'data:image/png;base64,';
    assert(typeof data === 'string' && data.startsWith(prefix) && data.length <= 6 * 1024 * 1024,
      'cold desktop framebuffer unavailable');
    const png = Buffer.from(data.slice(prefix.length), 'base64');
    assert(png.length >= 33 && png.subarray(0, 16).toString('hex') === '89504e470d0a1a0a0000000d49484452' &&
      png.readUInt32BE(16) === 1280 && png.readUInt32BE(20) === 800, 'unexpected cold framebuffer');
    Object.assign(n, {png, elapsed, captured: new Date().toISOString()});
    return socket;
  }

  async desktops(q, checks) {
    try {
      await super.desktops(q, checks);
      if (q.phase !== 'cold_restart') return;
      const n = this.navigation;
      assert(n?.png && checks.renewed_over_40_seconds, 'missing cold navigation capture');
      await privateFile(n.directory, true);
      const metadata = {
        version: 1, review: 'required', phase: q.phase, receipt_id: q.receipt_id,
        project_id: q.project_id, machine_id: q.machine_id,
        initial_generation: this.previous.generation, generation: q.generation,
        requested_url: n.url, captured_at: n.captured, after_content_ms: n.elapsed,
        image, sha256: createHash('sha256').update(n.png).digest('hex'),
      };
      this.live();
      await writeFile(join(n.directory, image), n.png, {flag: 'wx', mode: 0o600});
      this.live();
      await writeFile(join(n.directory, record), JSON.stringify(metadata) + '\n', {flag: 'wx', mode: 0o600});
    } finally {
      const original = this.navigation?.original;
      this.navigation = null;
      await original?.dispose();
    }
  }
}
