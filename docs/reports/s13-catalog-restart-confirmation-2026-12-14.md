# Template discovery and restart retries, 14 December 2026

The [catalog regression](../../internal/machines/discovery_integration_test.go)
reproduced three provisional results. A failed template registration replay
returned the template and a positive replay flag. A failed discovery commit
returned the catalog and management permission. An interrupted query after
the role lookup still returned management permission.

The [registration store](../../internal/machines/store.go) now suppresses
unconfirmed replay results. [Discovery](../../internal/machines/discovery.go)
discards the catalog and management permission on error. A successful query
with no quota still returns an empty list and the caller's current permission.
Reusing the original registration key leaves one template and one additional
audit event.

## Restart observations

The [restart fixture](../../internal/machines/restart_integration_test.go)
already tested a late report after a new incarnation started. It now interrupts
the original write and exact retries for both generations.

- The earlier generation's report is recorded once and stays unapplied.
  It leaves the new generation pending without a running interval.
- The current generation's running report advances the observed revision
  once and records one running interval.
- Both reports preserve the current operation ID, machine generation,
  compute reservation and disk reservation.

## Verification

All 11 selected catalog, admission, restart and observation tests passed
without skips under the Go 1.27.3 race detector on macOS ARM64. Both focused
cases passed three more times on a second disposable PostgreSQL 16.16 cluster.
Each fixture used a fresh migrated schema and a private Unix socket.

Run the focused cases with `SHAPEBOX_TEST_DATABASE_URL` set to a disposable database.

```sh
go test -p 1 -race -count=3 -tags integration \
  -run '^Test(TemplateDiscoveryCommitConfirmation|ColdRestartIncarnationsComputeAndHistoricalIsolation)$' \
  ./internal/machines
```

These fixtures exercise local store behavior with synthetic runtime reports.
They do not establish installed guest restart or browser behavior.
