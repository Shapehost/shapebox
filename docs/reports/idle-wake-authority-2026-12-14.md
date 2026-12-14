# Idle actions delayed by database locks, 14 December 2026

Five requests that started under a valid session still succeeded after
waiting for the machine idle lock until the session expired. A renewal
waiting on the individual lease row also changed the stored expiry after
its session ended. In a separate rollback test, wake returned a provisional
`resuming` result alongside the commit error.

The [idle action checks](../../internal/machines/idle.go) retain the existing
membership and session locks and recheck session expiry using the database
clock after acquiring the machine idle lock. [Lease writes](../../internal/machines/idle_leases.go)
repeat the check before commit. [Wake](../../internal/machines/idle_wake.go)
checks again after resume admission and withholds its result on errors.

## PostgreSQL scenarios

The [new tests](../../internal/machines/idle_authority_integration_test.go)
use `pg_blocking_pids` to confirm that the relevant requests are waiting.
The expiry tests use the PostgreSQL clock and the session row. The original
principal object remains unchanged.

| Scenario | Verified outcome |
| --- | --- |
| Machine idle lock held through session expiry | Wake, policy update, application activity, acquire and renew all refused. No new policy, reporter or lease. Existing lease unchanged. |
| Operator demoted to viewer while requests waited on membership | All five refused. This protection also passed before the change. |
| Renewal waiting on a locked lease row | Session expiry prevented renewal and preserved the original expiry. |
| Wake waiting on a locked capacity row | The expired session left the machine suspended with no resume operation. A fresh session could wake it. |
| Wake rollback and lost acknowledgements | The store returned empty results on rollback, a committed wake whose reply was lost and a retry whose reply was lost. A confirmed retry returned the one recorded operation. |

All 16 idle tests passed three times with race detection and no skips on
disposable PostgreSQL 16.16 and Go 1.27.3 on macOS ARM64. The audit,
machines and HTTP API unit suites and integration-tagged machines vet
passed in a clean source export with the changes applied.
With `SHAPEBOX_TEST_DATABASE_URL` set to a disposable database, run

```sh
go test -p 1 -race -count=3 -tags integration -timeout=5m -run '^TestIdle' ./internal/machines
```

These checks cover store-level admission and retry. They do not establish
installed wake through a private preview or continuity across hosts.
