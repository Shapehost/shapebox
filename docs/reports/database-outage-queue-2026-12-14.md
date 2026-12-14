# Database outage with queued machine creates, 14 December 2026

**Local coverage for the [M7 database drill](../runbooks/resilience-drills.md#m7-database-outage--postgresql-outage).**
[OPS-20](../security/findings-register.md#ops-20) still requires installed
drills. The database ran continuously on loopback. The fault proxy cut
only a disposable test pool off from PostgreSQL.

## Confirming an interruption

The [existing outage test](../../internal/machines/database_outage_integration_test.go)
races six creates against a timed disconnect. A fast run can finish those
creates before the cut. In its separate outage checks, each create, command
poll and heartbeat now has its own three-second budget so that a previous
blackholed call cannot exhaust the following call's deadline.

The [queued admission test](../../internal/machines/database_outage_pool_integration_test.go)
uses a one-connection pool. An independent database connection holds the
outbox table against writes. PostgreSQL must show a waiting writer after
the create has inserted the operation, machine, reservation and incarnation
in its transaction. The pool must then report one connection in use and
three more waits. The test cuts the proxy only after both observations.

The proxy closes the existing connection in both cases. It then either
refuses new connections or accepts them without forwarding data. At least
one queued caller must reach the proxy. The caller deadline cannot supply
the expected failure.

| Local observation | Refusal | Blackhole |
| --- | ---: | ---: |
| Interrupted calls returning infrastructure errors | 4 | 4 |
| Provisional machines or replay confirmations returned | 0 | 0 |
| Operations, machines, reservations and outbox events after rollback, each | 0 | 0 |
| Distinct admissions after reconnect | 2 | 2 |
| Confirmed replays | 2 | 2 |

After releasing the table lock the test waits for the writer to leave.
It checks committed state independently, restores forwarding and retries
the same two keys twice each through the original pool. Each response
matches the stored operation, machine, active reservation, incarnation and
outbox assignment. The capacity checks pass and no connection stays in use.

## Reproduction and limits

Point `SHAPEBOX_TEST_DATABASE_URL` at a disposable PostgreSQL instance
reachable over loopback TCP. On macOS ARM64, Go 1.27.3 and PostgreSQL
16.16, run the focused selection with

```sh
go test -tags=integration -race -v -shuffle=on -count=3 \
  -run '^Test(DatabaseOutageWithQueuedAdmissions|DatabaseOutageFailsClosedAndRetriesExactlyOnce|ReadyzTracksDatabaseOutageAndRecovery)$' \
  ./internal/machines ./internal/httpapi
```

This checks admission transactions, pool recovery and the separate HTTP
readiness fixture. The installed drill still needs a two-minute outage,
mutation status samples, workload continuity, service-manager and node
recovery observations, and cleanup. The single connection is a test
setting and establishes no production sizing recommendation.
