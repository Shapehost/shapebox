# M4-03 fork disclosure in Chromium

The [recovery dashboard](../../internal/httpapi/assets.go) showed the
[credential and identity warning](../fork-semantics.md) above Restore on
both the snapshot and publication rows. The confirmation remained readable
at 1440 × 900 and 390 × 844 after the wrapping fix in `970e0c28d`.

At `f48111af3` a simulated Linux snapshot restore expanded the 1440-pixel
page to 2110 pixels. The confirmation contained the restore answer, including
long runs of JSON without spaces. Its content needed 1787 pixels in a
794-pixel box. Applying the same wrapping rule as the catalog rows fixed
the overflow. The companion check measures both the message and page after
each simulated response.

## Evidence

Two runs of the final [companion check](../../scripts/lab/m4_03_fork_browser.mjs)
and [standard driver](../../scripts/lab/snapshot_recovery_browser.mjs) passed
in separate disposable PostgreSQL 16.16 clusters. The race-enabled Go 1.27.3
fixture on macOS ARM64 took 5.21 and 5.17 seconds. Node 22.22.3 drove headless
Chromium 151.0.7922.34 over loopback TLS. The counts below are per run.

| Catalog and response | Observed on both rows and both viewport sizes | Checks |
| --- | --- | --- |
| Seeded Linux catalog | Real template warning, disabled Restore and immutable initramfs guidance | 4 |
| Linux summary | Template text matched the simulated acceptance message | 4 |
| Legacy Android summary | Nested template warning appeared before Restore and the simulated answer repeated it | 4 |
| Missing summary | Both notices covered project scope, copied credentials, Android identifiers and keys, and SSH host key reset | 4 |

The seeded snapshot has no pinned initramfs. The companion checked this
refusal first. It then changed only the browser's in-memory eligibility and
template fields, clicked the real buttons and supplied simulated HTTP 202
answers in Playwright. No restore request reached the server. After each
click the dashboard retained its warning through a fresh catalog read and
disabled Restore again. The standard driver ran separately with unmodified
responses and compared the API and CLI catalogs.

Both runs passed the seed and private handoff checks. The fixture reported
credential and schema cleanup, with zero extra database schemas on independent
inspection. The browser, CLI state, screenshots and clusters were removed.
The 132 Node dashboard and driver tests passed. The CLI and machine package
checks at `f48111af3` passed 11 race-enabled tests, including the warning
before either restore action in the human-readable CLI catalog.

## Repeat

Use the [isolated browser fixture procedure](../snapshot-recovery-validation.md).
After the fresh handoff appears and **before** starting the standard driver,
run the following command on the same host.

```sh
node scripts/lab/m4_03_fork_browser.mjs "$SHAPEBOX_RECOVERY_BROWSER_DIR/handoff.json"
```

The companion exits without writing a completion receipt. Continue with the
standard driver for its own acceptance and fixture cleanup. A passing result
covers presentation only. Actual fork admission, guest identity reset, Android
device state and independent-host recovery require separate evidence.

## Source of the browser measurements

The measured revisions precede integration. The dashboard asset at
`f48111af3` matches `04caca8b2`. The corrected asset and Chromium
companion at `970e0c28d` match `9d9d6936d`. These comparisons identify
the reviewed files without implying a new browser run.
