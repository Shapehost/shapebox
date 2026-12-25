# Cold Firefox navigation review (BRW-27)

**Offline package reviewed. Installed navigation remains open.** The [dedicated adapter](../../scripts/lab/m3_fm_cold_navigation.mjs)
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
unchanged. Both local stagers then checked companion SHA-256
`bb11cec84902d87982c5f1fc15761822754452327905a188ec9d731ea6443c40`.
Archived packages remain unchanged. The local results leave the
[executor checks](../../scripts/lab/m3_browser_executor/README.md),
installed run and visual review open.

The subsequent [manifest damage checks](../reports/m4-recovery-display-2026-12-14.md)
through `8f0952b62` keep the fixture CLI open through the refresh and
wait for both invalid manifests. The shared Playwright loader is unchanged.
At that revision both offline stagers required companion SHA-256
`f75c5ae94d0bc95f95cd89e853d5180f0e334b2023a168639bceb8c35ec9deab`.
Two fresh cold packages matched byte for byte with staging manifest SHA-256
`b08a2063e1f8edecb18752238b43ebefa1480c42659de192af764e0207f29d7c`.
All seven staging tests passed on Python 3.9 and 3.12. All 28 companion,
workflow and navigation tests passed on Node 22.22.3. The [subsequent review](#historical-cold-package-for-pr-1174)
covers the package built after the source merge.

## Historical cold package for PR 1174

PR #1174 merge `667b6e2347c19117119a3347dd42d25f7c3d1917`.
The [stager](../../scripts/lab/m3_browser_executor/stage_cold_navigation.py)
generates a separate entry point, executor and validator for BRW-27.
Check the source column before staging and the staged column afterward.
These hashes apply only to the earlier validation.

| File | Source SHA-256 | Staged SHA-256 |
| --- | --- | --- |
| `stage_cold_navigation.py` | `502bf7f25e573f1e48801bd5e1e1504725f77f5f343de6fee9ef5f4a21031d5c` | — |
| `entry.mjs` | `4983f4e0ce87535058cd35981baaaa01be12e031d982466ac52598d1920717b9` | `25aba96ec018457478622f9fd2806842a984602937111bf77b00c2c5e9a6caec` |
| `executor.py` | `2b8dbde3efc1c257afce42518a82467d199c3407b1550deecad1730064918a99` | `57838555b8c7d243698cd37e2632c537f53e16244821e84a86dc0341551706ce` |
| `guardian.py` | `77faf7c5b3852b430f82fbe9673f03ed63fb29a15a035521eaa8f06168709d27` | `77faf7c5b3852b430f82fbe9673f03ed63fb29a15a035521eaa8f06168709d27` |
| `validate.py` | `bfedf6b10550e844c7398c578d5964aae1663f149850543a9ad6702075b0cc1a` | `572955367e0ca822444e6ee4356c484c6b4934838cec04a234327e2a5ec616bf` |
| `persistent_workflow_browser.mjs` | `5704e972a6fc96500f4c4270e6a2cdb88a6b5cf553bb4901b6e20ec12a3dca7b` | `5704e972a6fc96500f4c4270e6a2cdb88a6b5cf553bb4901b6e20ec12a3dca7b` |
| `snapshot_recovery_browser.mjs` | `f75c5ae94d0bc95f95cd89e853d5180f0e334b2023a168639bceb8c35ec9deab` | `f75c5ae94d0bc95f95cd89e853d5180f0e334b2023a168639bceb8c35ec9deab` |
| `m3_fm_cold_navigation.mjs` | `270c806af179557e5d0c7f7c0634d4ce934158d3aaf580836d5fe734791f7e1a` | `270c806af179557e5d0c7f7c0634d4ce934158d3aaf580836d5fe734791f7e1a` |
| `config.template.json` | — | `b6309a46c1a541ac0eee86f3139533778d2b97d14982d6ddafa61563ea8f36d8` |
| `staging-manifest.json` | — | `e08e7904d11cdfabf0a6f29ebcd6a710a0cf0c3a5fbaaf97327de7fa950a04e8` |

All seven synthetic checks passed in a fresh temporary VM with the
[reviewed image](m3-loopback-origin.md#browser-handoff). No live
configuration was created. Repeat validation in the approved environment,
review the actual configuration and include these hashes in the run
inventory. The [installed scope](#before-an-installed-run) and
[human review](#review-the-private-frame) remain required.

## Historical cold package for PR 1188

PR #1188 merge `b955ba9fb7aad05b7f89e3e72fa9395034b72480`. The persistent workflow adapter checked the gateway
close reason for viewer input and revocation. These pins apply only to
that earlier package.

| File | Source SHA-256 | Staged SHA-256 |
| --- | --- | --- |
| `stage_cold_navigation.py` | `eeea4528f133796bbed8100118fe501161529535d4ab1d958e579eb56be11ee6` | — |
| `entry.mjs` | `4983f4e0ce87535058cd35981baaaa01be12e031d982466ac52598d1920717b9` | `25aba96ec018457478622f9fd2806842a984602937111bf77b00c2c5e9a6caec` |
| `executor.py` | `2b8dbde3efc1c257afce42518a82467d199c3407b1550deecad1730064918a99` | `57838555b8c7d243698cd37e2632c537f53e16244821e84a86dc0341551706ce` |
| `guardian.py` | `77faf7c5b3852b430f82fbe9673f03ed63fb29a15a035521eaa8f06168709d27` | `77faf7c5b3852b430f82fbe9673f03ed63fb29a15a035521eaa8f06168709d27` |
| `validate.py` | `bfedf6b10550e844c7398c578d5964aae1663f149850543a9ad6702075b0cc1a` | `572955367e0ca822444e6ee4356c484c6b4934838cec04a234327e2a5ec616bf` |
| `persistent_workflow_browser.mjs` | `f2ff145c7b22cc8683924d1f38866113f1bbb32e29bb5fef86b63b07ae79aae8` | `f2ff145c7b22cc8683924d1f38866113f1bbb32e29bb5fef86b63b07ae79aae8` |
| `snapshot_recovery_browser.mjs` | `f75c5ae94d0bc95f95cd89e853d5180f0e334b2023a168639bceb8c35ec9deab` | `f75c5ae94d0bc95f95cd89e853d5180f0e334b2023a168639bceb8c35ec9deab` |
| `m3_fm_cold_navigation.mjs` | `270c806af179557e5d0c7f7c0634d4ce934158d3aaf580836d5fe734791f7e1a` | `270c806af179557e5d0c7f7c0634d4ce934158d3aaf580836d5fe734791f7e1a` |
| `config.template.json` | — | `6878f680b45480199edd1ea76a58d61b258177cf4029ad818efa98eeb64fe140` |
| `staging-manifest.json` | — | `ea0f9fca2a64eeb83aea52c130db31a519fb0ca7c9264c4ae587e2ef07122e77` |

## Offline cold package review

After publication, set `merge` to the full merge ID in the reviewed
table and `STAGE_DIR` to a new absolute path under a private directory.
Use a clean checkout with local Git history. Stop on any failure.

```sh
python3 -IB scripts/lab/m3_executor_review.py --cold --merge "$merge"
python3 -IB scripts/lab/m3_browser_executor/stage_cold_navigation.py --output "$STAGE_DIR"
python3 -IB scripts/lab/m3_executor_review.py --cold --merge "$merge" --stage "$STAGE_DIR"
```

The first check compares eight source files against the table and
the merge blobs. The last repeats that check and compares all nine
private files against the staged column, including the rewritten entry
point, executor and validator. Run it before validation or configuration.
A match establishes package identity only. Keep the W1 package separate.

## Reviewed cold package

Use PR #1264 merge `8e128dd4278543c2ade6931c96e0cae32364c23a`.
The [stager](../../scripts/lab/m3_browser_executor/stage_cold_navigation.py)
generates a separate entry point, executor and validator for BRW-27.
Check the source column before staging and the staged column afterward.
Use the staged executor digest for this case. Keep W1 unchanged.

| File | Source SHA-256 | Staged SHA-256 |
| --- | --- | --- |
| `stage_cold_navigation.py` | `55f5a0b539e9b04d6c9bbc60439dbd7acb29bb674b9f163e371862dca8b9fa60` | — |
| `entry.mjs` | `4983f4e0ce87535058cd35981baaaa01be12e031d982466ac52598d1920717b9` | `25aba96ec018457478622f9fd2806842a984602937111bf77b00c2c5e9a6caec` |
| `executor.py` | `2b8dbde3efc1c257afce42518a82467d199c3407b1550deecad1730064918a99` | `57838555b8c7d243698cd37e2632c537f53e16244821e84a86dc0341551706ce` |
| `guardian.py` | `77faf7c5b3852b430f82fbe9673f03ed63fb29a15a035521eaa8f06168709d27` | `77faf7c5b3852b430f82fbe9673f03ed63fb29a15a035521eaa8f06168709d27` |
| `validate.py` | `bfedf6b10550e844c7398c578d5964aae1663f149850543a9ad6702075b0cc1a` | `572955367e0ca822444e6ee4356c484c6b4934838cec04a234327e2a5ec616bf` |
| `persistent_workflow_browser.mjs` | `f2ff145c7b22cc8683924d1f38866113f1bbb32e29bb5fef86b63b07ae79aae8` | `f2ff145c7b22cc8683924d1f38866113f1bbb32e29bb5fef86b63b07ae79aae8` |
| `snapshot_recovery_browser.mjs` | `0a089b59b1710a73b1d3077c11d6e65cbee5974494068d7d947d525a62282ff3` | `0a089b59b1710a73b1d3077c11d6e65cbee5974494068d7d947d525a62282ff3` |
| `m3_fm_cold_navigation.mjs` | `270c806af179557e5d0c7f7c0634d4ce934158d3aaf580836d5fe734791f7e1a` | `270c806af179557e5d0c7f7c0634d4ce934158d3aaf580836d5fe734791f7e1a` |
| `config.template.json` | — | `48bb090befa089daf93d920f49649541c89eaacaad0e857fe5f6f8879af54a6b` |
| `staging-manifest.json` | — | `3fb76d79a9af3a10fc261797a359f35324dc4848fd84b743a97aabcbc238e658` |

Two offline packages matched byte for byte. The snapshot recovery adapter
checks disabled restore controls on both viewports.
Repeat the [executor checks](../../scripts/lab/m3_browser_executor/README.md)
with this package before an installed run. The earlier VM results apply
only to PR #1174. The [installed scope](#before-an-installed-run) and
[human review](#review-the-private-frame) remain required.
