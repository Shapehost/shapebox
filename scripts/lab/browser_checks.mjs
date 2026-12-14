import {randomUUID} from 'node:crypto';
import {link, open, unlink} from 'node:fs/promises';

// Publish a whole receipt once. A failed run lets Go clean up immediately.
export async function runBrowserChecks(h, checks, launch, exercise) {
  let passed = false;
  try {
    const browser = await launch();
    try {
      await exercise(browser, h);
    } finally {
      await browser.close();
    }
    passed = true;
  } finally {
    const receipt = {nonce: h.nonce, checks: Object.fromEntries(checks.map(key => [key, passed]))};
    const tmp = h.completion_file + '.' + randomUUID();
    const file = await open(tmp, 'wx', 0o600);
    try {
      try {
        await file.writeFile(JSON.stringify(receipt));
      } finally {
        await file.close();
      }
      await link(tmp, h.completion_file);
    } finally {
      await unlink(tmp);
    }
  }
}
