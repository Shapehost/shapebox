# Combined dashboard and PostgreSQL checks

At `328d3beb6`, the [browser runner](../../scripts/ci/dashboard_browser.py)
built the CLI and the race-enabled HTTP test binary once from a clean
archive. All four Chromium exercises passed with the same binaries.
Each test reported completed schema and credential cleanup. An independent
query found zero non-system schemas besides `public`. The disposable
PostgreSQL 16.16 cluster stopped and the private directory was removed.

| Fixture | What the browser exercised |
| --- | --- |
| [Idle](idle-browser-driver-2026-12-14.md) | Desktop and mobile policy deadlines, keepalive and wake refusal |
| [OIDC](oidc-browser-driver-2026-12-14.md) | Login and logout through a synthetic local TLS issuer |
| [Account recovery](account-recovery-browser-2026-12-14.md) | Mobile password change, session invalidation and recovery of a synthetic user |
| [Snapshot recovery](s22-snapshot-browser-2026-12-14.md) | CLI and API agreement, retry after a lost response and stale actions |

## Repeat the combined check

Use an isolated database named `shapebox_test` on literal loopback.
Set `SHAPEBOX_TEST_DATABASE_URL` privately to a PostgreSQL URL. The
runner accepts only `application_name` and `sslmode` query options.
Use Go 1.27.3 with race support, Node, Playwright and its matching Chromium.
From the repository root run

```sh
python3 -I scripts/ci/dashboard_browser.py --playwright /absolute/path/to/playwright/index.mjs
```

Omit the flag if Playwright is installed within module resolution. Require
all four passes and exit zero. The runner discards private diagnostics
and temporary screenshots. On failure check the disposable database for
incomplete cleanup before another run. An early wrapper draft placed
the module option ahead of the account driver's CLI argument and stopped
there. The corrected runner passed the full sequence. Two offline unit
tests passed on Python 3.9 and 3.12.

## Broader integration checks

The earlier `69384fe17` archive used Go race detection on macOS ARM64,
PostgreSQL 16.16 and synthetic data. Counts are top-level cases per
selection. They overlap other reports.

| Selection | Passed | Skipped | Follow-up |
| --- | ---: | ---: | --- |
| HTTP API | 243 | 4 | All four opt-in browser fixtures ran separately above on a later revision. |
| CLI | 98 | 1 | Initially four PostgreSQL tests refused the wrong database name. The complete CLI selection passed on loopback `shapebox_test`, including standalone Chromium. The root-only draft test passed separately on Linux ARM64 with capabilities dropped. |
| Enrollment | 86 | 0 | Includes simulated thirty-day challenge churn and eleven-day retention. |
| Nine other packages | 564 | 17 | Four service installation tests passed separately with Python 3.12 and the compiled plan reviewer. Twelve S3 tests ran separately, including one whose nested cases skipped here. |

The nine packages cover the control plane, audit, auth, operations, service
installation, shared limits, M3 teardown, snapshot storage and the D03
observer. Eleven nested skips included eight historical mutation cases
and three interrupted-collection cases. The separate loopback SeaweedFS
run passed all twelve selected contracts, including the three nested
collection cases, both paired restore formats after source removal and
both process-loss cases. [Compressed memory](s23-engine-memory-2026-12-14.md)
and storage-full checks require dedicated fixtures and were excluded
from that selection. No external storage, real provider account, physical
mobile device or installed guest was exercised.
