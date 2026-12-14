# Concurrent index builds during upgrade checks, 14 December 2026

**Wait for maintenance to finish and repeat the check before repairing
an invalid index.** PostgreSQL can show a newly created index as invalid
while its concurrent build waits for a writer. At `1adce8ce6`, the
preflight warned operators to confirm the build had stopped but also
returned drop and rebuild commands for all four active builds tested.

At `1bcfa66b6`, [upgrade-check](../../migrations/upgrade_check.go)
withholds that migration's statements when it sees the expected invalid
index and a granted `ShareUpdateExclusiveLock` on its table in the same
database. Other maintenance, including vacuum, can hold the same lock.
The advice asks the operator to wait and check again. The existing
`invalid_or_differs` state and `prebuild_recommended` flag remain.

## Rehearsal

The [active build test](../../migrations/active_prebuild_integration_test.go)
used a separate schema and 4,096 seeded operations for each index. It
started at schema 0079 for the three operation and transition indexes
and 0100 for the runtime event age index. Each run prebuilt the other
indexes for that migration.

1. An open transaction held a writer lock. PostgreSQL's blocking process
   list confirmed the concurrent index build was waiting. Preflight
   returned no repair commands. Another connection admitted an operation
   and committed its running and succeeded transitions.
2. The test cancelled its own build and released the writer. Preflight
   then returned exactly the drop and rebuild statements for the failed
   index. Applying the migration with that invalid index returned SQLSTATE
   `42P07` and left the ledger at the original version.
3. After rebuilding, preflight recommended no further work. Applying the
   migration twice recorded the target version once. Admission and both
   transitions replayed with the original identity and revisions after
   the failed migration and after each successful application.

The lock view is live, while the initial catalog uses a repeatable-read
snapshot. A builder can commit between those reads. Before returning
drop advice, the checker now reads the catalog again after the initial
transaction. It checks the object ID, schema, name, definition, validity
and table lock again. The [concurrent writer test](../../migrations/outbox_writer_integration_test.go)
captured a real invalid outbox index, let it finish under the same object
ID, then passed the stale repair proposal to that final check. The check
removed the commands. All 16,896 runtime events were visible through the
completed index.

## Verification and limits

A private PostgreSQL 16.16 cluster on macOS ARM64 used Unix sockets only.
Go 1.27.3 ran 11 tests three times under the race detector. All 33 runs
and 81 subtests passed. Vet passed. No migration test schemas remained
before server shutdown and removal of the temporary cluster.

With `SHAPEBOX_TEST_DATABASE_URL` set to a disposable PostgreSQL database,
run the following from the repository root.

```sh
go test -p 1 -race -v -count=3 -tags integration -timeout=10m \
  -run '^Test(UpgradeCheck.*|OutboxPrebuildWithWriters|UpgradeOutboxRuntimeAgeFrom100|OperationScanIndexes.*|SlowMigrationRegistry)$' ./migrations
go vet -tags integration ./migrations
```

The check takes no lasting lock. After the last observation, a new build
or a replacement object can change the situation again. Follow the
[operator checks](../operator/upgrade.md) before acting. A committed
schema upgrade still requires recovery into a fresh installation for
rollback. This rehearsal sets no retention window, adds no migration and
provides no installed build timing.
