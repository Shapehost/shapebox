# Dashboard runner cleanup review, 14 December 2026

The [combined dashboard checks](s39-dashboard-suite-2026-12-14.md)
passed on a clean archive of `44e93a791` with race detection, PostgreSQL
16.16 and local Chromium on macOS ARM64. Each of the four fixtures left
only its final result file. A separate PostgreSQL query counted zero
non-system schemas besides `public`.

## Driver loss

With an absolute path to a missing Playwright module at `d6252b9e9`,
the idle fixture rejected its failed checks and cleaned up. The snapshot
fixture waited for a completion file the driver never wrote. The
[runner](../../scripts/ci/dashboard_browser.py) terminated it after the
wait expired. At 31.7 seconds there was no fixture result and one schema
remained. This database was disposable and was removed with its cluster.

At `44e93a791`, only the dedicated fixture subprocess opts into the
[signal-aware context](../../internal/httpapi/snapshot_recovery_browser_integration_test.go).
On driver failure the runner requests termination immediately. The fixture
can then run deferred cleanup under an independent deadline. A hung fixture
is killed and reaped after 30 seconds. That fallback cannot prove cleanup.

For each failure series, build the binaries as in the runner, use a fresh
private loopback `shapebox_test` cluster and call `exercise` once per case
with separate work directories. Catch each expected failure to inspect
the result before the temporary directory is removed. For missing Node,
point the process search path at the private binary directory after building.
For missing Playwright, supply an absolute nonexistent module path.
Check the schema count independently before stopping each cluster.

| Driver fault | Fixture failures as expected | Results with completion false and both cleanup flags true | Extra schemas |
| --- | ---: | ---: | ---: |
| Missing Node | 4 | 4 | 0 |
| Missing Playwright | 4 | 4 | 0 |

## Readiness and receipts

The Go fixtures publish each handoff by renaming a fully written file.
The snapshot driver now publishes the completion file by linking a closed
private file into place. A previous receipt survives a duplicate attempt.
The runner requires exactly one named top-level Go pass and rejects any
skip, failure, stale handoff or missing cleanup confirmation.

The four driver test files passed 24 Node tests. The runner and staging
suites passed six tests on each of Python 3.9 and 3.12. Runner tests
simulate driver timeout and a hung fixture. Integration vet passed for
`internal/httpapi`. The updated [stager](../../scripts/lab/m3_browser_executor/stage.py)
binds the snapshot driver to SHA-256
`6eb626b7bd7b693a3307c30f4097ff5814f40a5b19428b2b607d10975ba2284f`.
Both adapters refused a deliberately incorrect pin before output creation.
These local checks leave installed browser acceptance and executor
qualification open. The combined run did not use an external issuer,
a deployed origin or an installed VM.
