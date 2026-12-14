# Runtime event retention, 14 December 2026

**Cleanup is disabled by default.** No deployment setting changed.
[O3](../design/outbox-retention.md#43-opt-in-prune-of-runtime-events-o3)
covers only superseded runtime observations in the outbox. The owner
still needs to select the window. The separate runtime observation table
and terminal operation history continue to grow.

## PostgreSQL checks

On disposable PostgreSQL 16.16, [migration 0101](../../migrations/0101_outbox_runtime_age.sql)
at `045e94c6d` passed three race runs of seven migration tests.
The tests covered a fresh schema, concurrent apply, replay, upgrade from
0100 with a valid prebuild and refusal of conflicting definitions.

Eight [operations checks](../../internal/operations/outbox_retention_integration_test.go)
passed three times with race detection. A deferred constraint forced a
commit failure after the delete statement succeeded. The caller returned
an error and zero committed rows. With that test constraint removed, three
successive batches removed 1,000, one and zero rows. The original command
and highest runtime revision survived. Other cases included active and
expired leases, competing transactions, rollback, replay, unrelated
operations, a damage notice and a highest revision with an older timestamp.

The [seeded query test](../../internal/operations/growth_integration_test.go)
used 8,192 operations and 16,384 runtime rows. The partial index occupied
385,024 bytes. PostgreSQL estimated a lower plan cost with it but the
measured block count increased from 959 to 1,351. The trial rolled back
both deletions. This does not demonstrate a throughput improvement.

## Separate migration and runtime logins

All four runtime retention tests passed three times each on PostgreSQL
16.16 and 17.12. Each disposable Linux ARM64 container had external
networking disabled and required SCRAM-SHA-256 on loopback TCP connections.
The [split-role test](../../internal/operations/outbox_role_split_integration_test.go)
used the normal owner migration and runtime privilege checks. A superuser
created the disposable database and roles. The runtime login admitted the
operation and ran cleanup. The owner independently compared committed rows.

- With the fixture's runtime `DELETE` privilege revoked, the startup check
  rejected the role and pruning returned SQLSTATE `42501`, zero deletions
  and an unchanged outbox.
- After the owner reconciled the standard grants, two cleanup passes removed
  one row and then zero. The aged request and highest runtime revision
  survived with all fields intact, even though revision 2 had an older
  timestamp than revision 1. Replaying admission returned the same operation.
  No fixture roles remained after either suite.

Run the following against a disposable PostgreSQL server with
`SHAPEBOX_TEST_DATABASE_URL` set to a superuser login. Check that the split
test ran, since the fixture skips when it cannot create roles.

```sh
go test -tags integration -count=3 -v ./internal/operations -run '^TestRuntimeRetention'
```

## Local index timing

A separate private PostgreSQL 16.16 cluster on macOS ARM64 used the
operation and outbox schema from 0001 and 0002 with the current event type
constraint. Seed 10,000 operation IDs padded to 32 digits and 100 events
per ID. Revision zero is a request and revisions 1 through 99 are runtime
observations. Each payload contains a running state and machine ID. Each
revision shares one timestamp across machines, 30 seconds apart. Run
`ANALYZE outbox_events` before building.

The million-row relation including existing indexes occupied 524,066,816
bytes. One normal index build took 132.802 ms. After dropping that test
index the [concurrent prebuild](../operator/upgrade.md#runtime-event-age-index-0101)
took 172.967 ms. PostgreSQL reported a ready and valid index of 6,905,856
bytes. There were no competing writers. The repeated timestamps allow
strong B-tree deduplication. These local timings cannot predict the
installed build duration, writer stalls or peak disk requirement.

## Concurrent writes and replay

The [prebuild test](../../migrations/outbox_writer_integration_test.go)
started at schema 0100 with 256 operations and 64 runtime observations each.
One open transaction added revision 65. PostgreSQL reported that this
transaction blocked the concurrent index build. A different connection
committed revision 66 for every operation while the builder waited. After
the first writer committed, the build finished. Applying 0101 twice kept
the same ready, live and valid index with 101 ledger entries. All 256
histories contained 66 revisions. A forced index scan counted 16,896 rows.
The forced plan checks visibility only.

The [runtime writer test](../../internal/machines/outbox_retention_writer_integration_test.go)
used the authenticated observation store. After 32 successful reports the
fixture aged the outbox by two days. A test trigger paused the next writer
after its outbox insert and before commit. PostgreSQL confirmed the lock
wait. With a one-hour test window and a limit of ten, cleanup removed
10, 10, 10, 1 and 0 rows in successive commits, preserving revision 32.
After the writer committed, two passes removed one and zero rows. Revision
33 survived. All 33 original reports returned identical receipts on replay.
Changing the first report under its old key raised a conflict. The command
and transition rows were unchanged.

Both tests ran three times per environment alongside migration refusal,
seeded plan, prune replay and committed batch tests. Local PostgreSQL 16.16
on macOS ARM64 used Go 1.27.3 with the race detector. Separate disposable
Linux ARM64 PostgreSQL 16.16 and 17.12 containers ran the same six tests
without race detection. Those containers had external networking disabled
and used trusted connections inside the container. These runs used fixture
superusers. They supply no installed timing or production retention window.

With the disposable database variable above, reproduce the six checks with

```sh
go test -p 1 -race -count=3 -tags integration \
  -run '^Test(OutboxPrebuildWithWriters|RuntimeRetentionDuringObservation|RuntimeRetentionPreservesReplay|RuntimeRetentionCommittedBatch|UpgradeOutboxRuntimeAgeFrom100|SeededOperationHistoryPlans)$' \
  ./migrations ./internal/operations ./internal/machines
```

## Operator checks

The [loop tests](../../cmd/control-plane/outbox_prune_test.go) cover disabled
and historical modes, cadence, timeout, cancellation and counter updates.
Prometheus 2.55.1 and 3.7.3 each accepted 59 rules and three test files.
Before enabling cleanup, verify the agreed window, database permissions,
upgrade and backup recovery on the target installation. See the
[alert procedure](../runbooks/alerts.md#shapeboxoutboxtablelarge).

The [schema 0102 stream test](s36-outbox-stream-2026-12-14.md) also checks
live delivery and cursor replay while two cleanup transactions compete.
