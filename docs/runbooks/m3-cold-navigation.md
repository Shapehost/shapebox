# Cold Firefox navigation review (BRW-27)

**Source only.** The [dedicated adapter](../../scripts/lab/m3_fm_cold_navigation.mjs)
collects a frame for human review. The [ordinary workflow](m3-installed-fault-matrix.md)
still opens `about:blank` and checks for a content process. Preserve its
pinned executor, receipts and the [earlier loading frame](../reports/m3-desktop-integration-2026-11-14.md#attempt-12-cold-receipt-passed--normal-teardown-pending).

## Before an installed run

1. Include guest HTTPS navigation to `https://www.kernel.org/` and private
   framebuffer collection in the approved LW2 scope. Use a disposable
   desktop with synthetic data, the release N agent and a fresh run directory.
2. Review the [separate offline package](#offline-packaging) and pin its
   inputs and generated outputs against the merge commit. Keep the case held
   until the generated validator passes on the approved executor, the
   actual configuration is reviewed and the run inventory includes all
   hashes. Never patch a staged W1 executor.
3. Run this case separately from W1. Retain the initial, cold and deleted
   receipts and the runner's final cleanup and acceptance results. An
   interrupted or failed run earns no credit even if a frame exists.

## Review the private frame

The initial phase uses the normal blank page. On cold restart, after
closure of the old stream and refusal of the stale ticket, the adapter
requests a new Firefox window with a random URL fragment. It captures the
1280 × 800 noVNC canvas on the original control stream after at least
40 seconds of renewal following the content process check. The browser
receipts retain their original meaning.

- Keep both `cold-firefox.png` and `cold-firefox.json` private. Compare the
  image SHA-256 with the record. Match project, machine, generations and
  cold receipt identifier to both browser phases. Require the exact
  requested URL fragment in the active Firefox address bar.
- Inspect the decoded image at full resolution. Require a loaded Linux
  Kernel Archives page with recognizable page content, including release
  entries. Reject blank, loading, error, certificate warning, obscured,
  restored-tab or ambiguous captures. Record the reviewer's decision and
  image digest in the window report. A frame cannot prove a fresh network
  fetch or a complete browser sandbox.
- The adapter reports `review: required` even on success. A content process,
  a successful workflow or matching hashes alone cannot close BRW-27.

Run `node --test scripts/lab/m3_fm_cold_navigation_test.mjs` locally.
The tests simulate the desktop and advance the renewal clock without
opening a browser or sending a network request.

## Offline packaging

Use a new absolute destination under a private 0700 parent. The
[BRW-27 stager](../../scripts/lab/m3_browser_executor/stage_cold_navigation.py)
checks all seven input digests before writing anything. It adds the
adapter to the exact module allowlist, read-only mounts and validator
copies. The generated entry creates a `ColdNavigationAdapter` while
retaining W1's request, work directory, profile, TLS and memory checks.
The [ordinary stager](../../scripts/lab/m3_browser_executor/stage.py)
continues to omit navigation. Neither stager creates a live configuration.

```sh
python3 -I -B scripts/lab/m3_browser_executor/test_stage_cold_navigation.py
python3 -I -B scripts/lab/m3_browser_executor/stage_cold_navigation.py --output "$NEW_PRIVATE_DIRECTORY"
```

On 14 December the offline rehearsal produced two identical staging
manifests. The SHA-256 was
`538a292a3a0cf11211dafb0686bfa01a4130583c83fd3d0c0b95bdca9500c38e`.
All generated JavaScript modules parsed and the adapter imported locally.
Python 3.9 and 3.12 passed the four package and three ordinary staging
tests. The ten snapshot companion tests, seven ordinary browser tests
and eleven navigation tests passed on Node 22.22.3.

Compared with the [earlier snapshot companion](../reports/s39-browser-cleanup-review-2026-12-14.md),
the reviewed source through `803b55dcc` added recovery confirmation and
desktop, mobile and CLI assertions. The shared Playwright loader was
unchanged. Both local stagers now check companion SHA-256
`bb11cec84902d87982c5f1fc15761822754452327905a188ec9d731ea6443c40`.
Archived packages remain unchanged. The local results leave the
[executor checks](../../scripts/lab/m3_browser_executor/README.md),
installed run and visual review open.
