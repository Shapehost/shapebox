# PostgreSQL transfer event rehearsal, 14 December 2026

**A mixed session prune can stall unrelated maintenance.** The
[test fixture](../../internal/machines/transfer_fence_events_integration_test.go)
at `2e4cd76aa` installed a scratch hold on one of two machines in the same
project. Pruning both machines' expired records together rolled back the
entire batch. Selecting only the other machine then succeeded with the
original retention and tombstone checks. A future transfer implementation
must address repeated selection of a held record. The current scheduler
has no transfer-aware filtering. A [follow-up rehearsal](checkpoint-transfer-prune-2026-12-14.md)
tests a bounded selection pass and retry on all four session tables.

## Coverage

The fixture added a test table, function and eight triggers to a fresh
schema with all 102 migrations applied. The production constraints and
triggers remained in force for the event probes. Each of the
[nine uncovered event combinations](checkpoint-transfer-writers-2026-12-14.md#events-to-exercise-separately)
reached the scratch guard.

| Event | Observed behavior |
| --- | --- |
| Insert into `machines` | A fresh create succeeded. Replaying a held ID reached the guard before `ON CONFLICT DO NOTHING`. A hold references an existing machine, so this cannot test competing reservations of a new ID. |
| Insert into `machine_command_receipts` | A receipt for an unacknowledged machine passed the unfenced control and was refused under the test hold. |
| Insert or update `machine_reservations` | A new charge and compute release were refused. Reassigning a charge was refused when either the previous or proposed machine was held. |
| Delete from `machine_execs` | Deleting a completed fixture record passed the control and was refused under the hold. This exercises the SQL event only. |
| Delete from `terminal_sessions`, `desktop_sessions`, `preview_routes` or `file_transfers` | The real retention batch returned zero pruned records on either lock contention or a committed hold. Both parent rows, the child counts and the empty tombstone set survived each rollback. The separate successful retry removed the unrelated record and its children and kept its tombstone. |

Direct controls forced deferred constraints before rolling back. The
tests required SQLSTATE `23514` with the scratch constraint name and
compared complete row digests after rollback. In an independent source
copy, removing the old machine from the scratch update check caused only
the old-lineage test to fail. The new-lineage check still passed.

## Competing transactions

The fixture observed both wait directions using `pg_blocking_pids` on
separate PostgreSQL connections at read committed isolation.

- When admission held the machine lock first, the reservation writer
  waited. Committing the hold refused the write. Rolling the hold back
  allowed the write, which the fixture then rolled back.
- When the reservation writer held the shared machine lock first,
  admission saw the old charge before locking. It waited for the writer
  to commit, then rechecked in a separate statement under the lock and
  inserted no hold. The compute release remained committed.

The deletion probes used `FOR SHARE NOWAIT` because
[retention](../../internal/machines/session_retention.go) already holds
project and session locks. A busy machine returned `55P03`. This is an
experimental refusal strategy. It gives no approval for a new lock order
or for an exception allowing deletion of held records.

## Reproduction and limits

Go 1.27.3 on macOS ARM64 ran the four new integration tests and four
existing catalog and source checks three times against a dedicated
PostgreSQL 16.16 cluster. All 24 runs passed under race detection without
skips. The separate catalog drift check uses its own rolled-back trigger
mutation. Native and Linux AMD64 integration vet passed for machines.
The temporary clusters were stopped and removed.

With `SHAPEBOX_TEST_DATABASE_URL` selecting an isolated test database, run

```sh
go test -p 1 -race -v -count=3 -tags integration -timeout=5m \
  -run '^TestTransferFence' ./internal/machines ./migrations
```

The hold models a refusal on an existing machine. It implements no
production policy, successor assignment, grant check or transfer.
Individual application paths across the full writer inventory still need
acceptance against the eventual policy.
