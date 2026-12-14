# Transfer writer coverage at schema 102, 14 December 2026

**Transfer enforcement remains proposed.** Migration 0102 makes machine
placement immutable. It does not install a transfer fence. The
[design](../design/m5-06-durable-suspend-fenced-recovery.md#51-cp-admission)
requires separate consideration of each writer, including retries and
operations that release a hold.

## What the tests cover

The [initial writer list](../../migrations/transfer_fence_initial_writers_test.go)
and [additional writer list](../../migrations/transfer_fence_writers_test.go)
record the table, verb and enclosing function or variable at `80149d167`.
A statement repeated in different branches counts separately. The one
session parent delete counts once per possible table. Each upsert counts
once, with both events checked against the trigger mask.

| Scope | Tables | Inserts | Upserts | Updates | Deletes | Total |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Initial proposal | 54 | 84 | 2 | 239 | 5 | 330 |
| Additional candidates | 26 | 26 | 8 | 44 | 14 | 92 |
| Combined | 80 | 110 | 10 | 283 | 19 | 422 |

The [previous scan](checkpoint-transfer-fence-inventory-2026-12-14.md)
counted 91 writes outside the initial proposal. It missed
[control-plane restore](../../internal/cprecovery/restore.go), where
`fence` qualifies a table name with the restored schema and revokes
unrevoked preview browser sessions. Preserve that revocation during
restore. A rule blocking every update to this table could abort restore.
Two parent deletes on `auth_sessions` remain separate cascade checks
outside the 422 sites.

## Events to exercise separately

The [catalog test](../../migrations/transfer_fence_inventory_integration_test.go)
checks real PostgreSQL reboot trigger functions, masks and enabled state.
Two companion checks compare the writer table sets to the catalog
classification and the verbs found in Go to those masks. Nine table and
event combinations account for 41 writes in the initial list that copying
the reboot masks would miss.

| Table | Event | Sites | Paths for review |
| --- | --- | ---: | --- |
| `machines` | Insert | 3 | Create, snapshot restore and publication restore |
| `machine_command_receipts` | Insert | 4 | Command acknowledgement, cold recovery, ordinary resume and transition resume |
| `machine_reservations` | Insert | 3 | Create and both restore paths |
| `machine_reservations` | Update | 26 | Compute holds, disk releases, transitions, aborts, deletion and reboot settlement |
| `machine_execs` | Delete | 1 | Exec retirement completion |
| `terminal_sessions`, `desktop_sessions`, `file_transfers`, `preview_routes` | Delete | 4 | [Session pruning](../../internal/machines/session_retention.go) selects the parent table dynamically after child cleanup and tombstone insertion |

The [scratch transaction follow-up](checkpoint-transfer-events-2026-12-14.md)
exercises these nine combinations on disposable PostgreSQL schemas.
These are inputs to the proposed transfer policy. The event comparison
does not determine whether another constraint already limits a write,
whether a specific transaction can reach it or whether it should be
allowed during transfer.

## Reproduction and limits

Go 1.27.3 on macOS ARM64 and disposable PostgreSQL 16.16 ran ten tests
three times under race detection. All 30 passed without skips, including
the four session surfaces and interrupted batch rollback. Native and
Linux AMD64 integration vet passed for migrations. In a separate source
copy the guard detected an extra schema-qualified command receipt update
under `cmd`, a missing restore revocation and a changed session table
that omitted one delete and duplicated another.

With `SHAPEBOX_TEST_DATABASE_URL` selecting a disposable database, run

```sh
tests='^Test(TransferFence.*|MachineNodeWriteOnce|RebootFenceCompletenessUpgradeFencesHistoryTables|RebootFenceSnapshotHoldsMigration|SessionPruneTombstonesRecordsPastRetention|SessionPruneInterruptedLeavesNoPartialBatch|TransferPlacementReaders)$'
go test -p 1 -race -v -count=3 -tags integration -timeout=5m -run "$tests" ./migrations ./internal/machines
```

The scanner examines Go source under `cmd`, `internal` and `migrations`,
excluding test files and testdata. It recognizes SQL literals and the two
dynamic forms described above. Arbitrary computed SQL, predicate changes,
database functions and grant-only paths still need separate review.
No transfer, new trigger or authority was enabled.
