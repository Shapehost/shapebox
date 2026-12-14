# Snapshot recovery after manifest damage, 14 December 2026

A real Chromium refresh retained the recorded states and charges of two
snapshots after their manifests failed validation. The CLI and dashboard
reported unknown consistency and historical durability for both, and
showed no captured disk sizes. A healthy neighboring snapshot remained
available with its Delete button enabled.

This extends the [simulated dashboard checks](s22-manifest-recovery-2026-12-14.md#verification)
on the product code at `8a367e98c`. After the stale-action checks the
[fixture](../../internal/httpapi/snapshot_recovery_browser_integration_test.go)
replaced two manifests with an unexpected JSON object in its own schema.
It left the reservations, publication records and transfer references intact.

| Recorded state | Local available | Local reservation | Transfer references |
| --- | --- | ---: | ---: |
| ready | No | 256 MiB | 1 |
| deleted | No | 0 MiB | 0 |

At 1440×900 and 390×844 the [driver](../../scripts/lab/snapshot_recovery_browser.mjs)
checked both rows, all three disabled snapshot controls and the reasons
shown beside them. Neither viewport had horizontal page overflow. The
deleted snapshot's released publication retained its 256 MiB remote
reservation. Its Restore control was disabled because the source manifest
was unavailable or inconsistent. The CLI reported the same reason.
The CLI JSON snapshot and publication lists matched the API.

## Local verification

Two runs of the SnapshotRecovery case from the
[dashboard runner](../../scripts/ci/dashboard_browser.py) passed using
Chromium 151.0.7922.34 on macOS ARM64, Go 1.27.3 with a race-enabled HTTP
test binary, the matching CLI and disposable loopback PostgreSQL 16.16.
Each run used a fresh schema and private directory. Both confirmed schema
and credential cleanup. An independent database query after each run
found zero extra schemas. The temporary server, database, CLI state and
screenshots were removed.

During review we found that a manual refresh leaves the mutation flags
idle while the request is in flight. The driver now waits for both damaged
records to show `manifest_invalid` in the dashboard data before checking
the rendered rows. Two additional Chromium runs passed with this wait,
each with a fresh schema and confirmed schema and credential cleanup. A
query after the second run found zero extra schemas. The disposable
PostgreSQL cluster and browser artifacts were removed.

The four focused HTTP cases and ten driver tests passed. Integration vet
passed. Follow the [browser procedure](../snapshot-recovery-validation.md)
for the full fixture, including its private handoff. The focused checks
below require a disposable test database for integration cases.

```sh
go test -race -count=1 -tags integration ./internal/httpapi \
  -run '^TestSnapshotRecovery(BrowserSeedContracts|BrowserPrivateHandoff|BrowserConfiguration|HTTPProjectIsolation)$' -v
node --test scripts/lab/snapshot_recovery_browser_test.mjs
go vet -tags integration ./internal/httpapi
```

These results cover presentation of seeded metadata. No runtime, guest,
provider, physical disk damage or off-host recovery was exercised.
