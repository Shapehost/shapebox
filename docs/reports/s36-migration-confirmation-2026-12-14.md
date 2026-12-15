# Populated upgrade through schema 102, 14 December 2026

At `d4752381528c6c6c432c0cbc98fd0370717c37af`, both paths from
schema 100 through [the outbox age index](../../migrations/0101_outbox_runtime_age.sql)
and [the placement trigger](../../migrations/0102_machine_node_write_once.sql)
survived a simulated failure immediately before commit. No migration SQL
or release pins changed.

## What the transaction preserved

The [new fixture](../../migrations/paired_upgrade_integration_test.go)
starts with two operations, a pending request, a delivered runtime event
and an unresolved synthetic upgrade grant with its head and outcome.
It compares complete logical rows including the first 100 migration
ledger entries. The grant contains opaque fixture bytes. The test
does not authenticate a node service upgrade or issue real authority.

The runner's transaction saw both DDL changes and 102 ledger entries
before the callback returned an error. Afterwards the visible ledger
had 100 entries. The original check excluded an enabled placement
trigger. The follow-up below verified its absence from `pg_trigger`. The
transactionally created index disappeared. In a separate schema the
operator's earlier concurrent index build retained its original object
identifier through rollback and retry.

Both retries installed the index and enabled the placement trigger.
Runners ending at 100 and 101 then refused the newer ledger with
`ErrUnknownVersion`. Reapplying 102 preserved the rows and original
committed index identity. This is a rollback before commit. There is
no demonstrated in-place downgrade after commit.

[Populated placement checks](checkpoint-machine-placement-2026-12-14.md)
exercise writes to existing machines. The [writer overlap test](outbox-retention-2026-12-14.md)
covers the concurrent prebuild with live synthetic writers. This
additional run checks the two migrations together on one connection
pool per schema.

## Interruption after committing schema 101, 15 December 2026

The [placement test](../../migrations/machine_node_write_once_integration_test.go)
now interrupts 102 after its enabled trigger and ledger entry are visible
in the transaction. The database already holds a machine, its incarnation
and its reservation. Rollback removes the trigger and its function, and
a temporary placement change still passes deferred checks at 101.
The test rolls back that change, retries 102 and confirms that the
same placement change fails. The original index identity, first 101
ledger rows and three placement records survive both rollback and retry.

On `af3ec5a60` with this test, all four subtests passed three times
on disposable PostgreSQL 16.16 in 5.886 seconds. Integration vet passed.
The private socket-only cluster was stopped and removed.

```sh
go test -tags integration ./migrations -race -count=3 -v \
  -run 'Test(MachineNodeWriteOnce|PopulatedUpgrade100Through102)$'
```

## Verification

Go 1.27.3 on macOS ARM64 used disposable PostgreSQL 16.16 clusters
reachable only over private Unix sockets. The focused run used
`0c533433c` plus the test committed in `d47523815`. Both strategies in all
three repetitions passed under the race detector. In a separate
temporary archive, forcing the runner to commit on callback error made
both strategies fail at the schema 100 rollback check. The mutation
was discarded. Both vet configurations and the untagged migration
tests passed on the clean commit.

The full migration suite from a clean archive at `d47523815` passed
all 110 top-level tests under the race detector in 103.666 seconds
without skips. The temporary clusters stopped and their fixture
directories were removed. No installed database was changed.

A focused rerun on `1c8f077b3` with the revised fixture required no
matching trigger row at schema 100 and ordinary enablement (`O`) at
102. Both paths passed three times under the race detector in 4.099
seconds on disposable PostgreSQL 16.16. In a separate temporary copy,
recreating and disabling the trigger after rollback made both paths
fail at schema 100 with state `D` instead of `absent`. Both runs
stopped their clusters and removed the temporary copies.

Use an isolated PostgreSQL test database via `SHAPEBOX_TEST_DATABASE_URL`.
For the complete selection provide the repository's separate restore
database and PostgreSQL tools as well.

```sh
go test -p 1 -race -v -count=3 -tags integration \
  -run '^TestPopulatedUpgrade100Through102$' ./migrations
go test -p 1 -race -v -count=1 -tags integration -timeout=15m ./migrations
go vet -p 1 ./migrations
go vet -p 1 -tags integration ./migrations
```

## Populated migration 0099 to 0100 follow-up, 2026-12-15

On `af3ec5a60` with the accompanying test, PostgreSQL 16.16 held one
open grant and one each voided, expired and reported. The test stopped
the migration after the new index and ledger entry became visible in
the transaction. Rollback removed both. Retry installed the index,
the 0099 plan refused the newer schema, and reapplying 0100 preserved
the index identity. The upgrade head, grants, outcomes and prior
migration rows matched the original fixture throughout.

All five selected tests passed three times with race detection in
8.293 seconds. Integration vet passed. The private socket-only
cluster was stopped and removed. This covers transactional database
recovery with synthetic grants. Installed service interruption and
rollback still require their own drill.

```sh
go test -tags integration ./migrations -race -count=3 -v \
  -run 'Test(NodeUpgradeHistory|UpgradeIssuerMigrationFrom98|UpgradeUnresolvedIndexFrom99|PopulatedUpgrade)'
go vet -tags integration ./migrations
```
