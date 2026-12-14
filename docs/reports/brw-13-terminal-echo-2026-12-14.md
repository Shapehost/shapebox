# BRW-13 local terminal echo timing, 14 December 2026

[BRW-13](../security/findings-register.md#brw-13) remains open. This adds
a loopback measurement to the [composition checks](s20-browser-lifecycle-2026-12-14.md#terminal-composition).
No latency objective has been adopted.

## What the timer measures

The [desktop test](../../scripts/lab/persistent_workflow_browser_desktop_test.mjs)
opens the shipped dashboard terminal as an operator. In one page, a capture
listener reads `performance.now()` at `keydown` or `compositionend`. A DOM
mutation observer stops the timer when xterm's output rows contain the
entire expected line. The helper textarea and composition overlay do not
count. For each sample the [loopback peer](../../scripts/lab/m3_browser_executor/memory_probe_fake.mjs)
independently reports the length and SHA-256 of its pending UTF-8 bytes.
A missing echo or mismatched digest fails the test. The five-second wait
is a test watchdog.

First the peer holds the echo of a committed 家. Once the peer has the
bytes, two further read polls must leave the timer pending. Releasing
the echo must complete it. This control is excluded from the timing set.
A temporary test copy that omitted the hold failed with a completed
34.9 ms sample while the timer was expected to be pending.

Twenty consecutive pairs follow, each an ASCII key (a through t) and a
composition of か committed as 家. The test waits for each echo before
sending the next input. Each distribution uses nearest ranks 10 and 19
of 20 for p50 and p95. Run from the repository root with installed
Playwright and Chromium.

```sh
node --test --test-name-pattern='terminal echo latency|terminal composition' scripts/lab/persistent_workflow_browser_desktop_test.mjs
```

## Local observations

Three consecutive runs passed on macOS ARM64, Node 22.22.3 and headless
Chromium 151.0.7922.34. Timings are milliseconds on a shared workstation.

| Run | Key p50 | Key p95 | Key max | Commit p50 | Commit p95 | Commit max |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 39.3 | 47.4 | 48.1 | 38.2 | 46.0 | 46.5 |
| 2 | 39.4 | 48.3 | 48.4 | 38.6 | 46.2 | 46.4 |
| 3 | 40.2 | 47.7 | 49.5 | 38.3 | 47.5 | 48.0 |

The peer simulates a TTY, including a 50 ms empty-read timer. Chromium
used DevTools composition events. The optional Firefox run could not start
with the expected Playwright build 1538 absent. Temporary launch overrides
for local builds 1543 and 1532 failed at profile startup or timed out.
No Firefox timing is claimed.

## Remaining qualification

The owner still needs to set the latency objective, workload, sample size
and supported network conditions. Installed testing must exercise a real
guest PTY and native OS input methods, including candidate conversion,
commit and cancellation. These measurements exclude time spent selecting
a candidate and physical display latency after the DOM update.
