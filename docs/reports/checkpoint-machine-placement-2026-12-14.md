# Machine placement guard, 14 December 2026

[Migration 0102](../../migrations/0102_machine_node_write_once.sql) in
`9c17d5ce2` implements the write-once node rule from
[durable suspend §5.1](../design/m5-06-durable-suspend-fenced-recovery.md#51-cp-admission).
It preserves every earlier [migration identity](../../migrations/migrate.go)
and introduces no backfill. This is local schema evidence. No installed
database was upgraded.

## Placement before and after the migration

The 31 unlocked placement reads rely on the same machine staying on its
original node between lookup and locking. The earlier list of 27 omitted
`suspendTx`, `AbortCheckpointSuspend`, `FenceCheckpointDamage` and
`DisposeCheckpointSuspendResidue`. The [reader test](../../internal/machines/transfer_placement_readers_test.go)
checks the design list against direct single-column SQL literals, including
a seeded extra lookup. Dynamic SQL, joins, lock ordering and route behavior
need separate review. The composite reservation key in
[0009](../../migrations/0009_machine_admission.sql) and the deferred current
incarnation key in [0014](../../migrations/0014_machine_incarnations.sql)
check consistency. A consistent set of rows can still change placement.

The [integration fixture](../../migrations/machine_node_write_once_integration_test.go)
created a machine, its current incarnation and reservation on node A, with
a second valid node B. Under schema 101 the fixture could replace the
reservation and change both the incarnation and the machine to B in one
transaction. It forced all deferred constraints immediately, read back B
and rolled back. No triggers were disabled. This reproduces a database
invariant gap. The review found no production writer intentionally moving
a machine in place.

On both a fresh database and an upgrade from populated schema 101, repeated
migration application succeeded. PostgreSQL rejected each of these changes
with SQLSTATE `23514` and constraint `machines_node_write_once`.

- Direct assignment to the other valid node
- Assignment to null
- A conflicting insert that attempted to update placement
- The coordinated change that had passed all foreign keys before upgrade

The original reservation and incarnation survived the failed transaction.
A same-node update with a new observation time and insertion of a separate
machine on B both succeeded. Actual concurrent restart and deleted-owner
tests continued to pass. The latter uses privileged replica mode only for
its deliberate corrupt-state cases.

## Reproduction

The disposable loopback clusters ran PostgreSQL 16.16 with Go 1.27.3 on
macOS arm64. The full migration package passed 106 top-level tests in
59.513 seconds. Six selected machine tests passed in 5.179 seconds. Neither
race run had failures or skips. Native and Linux amd64 integration vet for
the migration package and the untagged migration tests also passed.

With `SHAPEBOX_TEST_DATABASE_URL` pointing to an isolated test database
with the privileges required by the database fixtures, run

```sh
go test -p 1 -race -run '^TestTransferPlacementReaders$' ./internal/machines
go test -p 1 -race -v -count=1 -tags integration -timeout=5m ./migrations
go test -p 1 -race -v -count=1 -tags integration -timeout=5m ./internal/machines \
  -run '^Test(RebootRegistrationAcceptsDeletedOwner|ColdRestartIncarnationsComputeAndHistoricalIsolation|ConcurrentRestartKeysAndHeadIdentity|FailedStartupReleasesOnlyCurrentCompute|RestartGenerationBoundDoesNotReacquireCompute|TransferGrantReview)$'
```

## Remaining boundaries

The trigger guards updates naming `machines.node_id` under ordinary trigger
execution. It does not guard privileged trigger bypass, deletion and reuse
of a machine identity, or an unrelated future trigger rewriting placement
on a different column update. Keep the migration owner separate from the
runtime role. Creating a trigger still takes a table lock. Include migration
102 in the next release and upgrade rehearsal before claiming installed
coverage.

S7a still needs the transfer states, source fence, successor admission,
[grant refusals](checkpoint-transfer-grants-2026-12-14.md), the
[write matrix](checkpoint-transfer-fence-inventory-2026-12-14.md),
concurrency against R1 and R2, settlement and the installed return drill.
