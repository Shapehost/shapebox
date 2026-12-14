# Snapshot delivery and recovery under interruption, 14 December 2026

A commit error can mean either a rollback or a lost acknowledgement after a
successful write. Retry capture or deletion with the original idempotency key.
The store now returns an empty result and a false replay flag until it can
confirm the transaction.

The [PostgreSQL regressions](../../internal/machines/snapshot_delivery_commit_integration_test.go)
reproduced populated store results alongside commit errors before the fix.
They check four boundaries.

| Boundary | Expected result |
| --- | --- |
| [Admission](../../internal/machines/snapshot.go) | A rollback leaves state unchanged. A lost acknowledgement and subsequent retries leave one pending operation, one additional audit event and one 256 MiB reservation. |
| [Delivery](../../internal/machines/snapshot_delivery.go) | A commit error withholds the command or signed grant. A successful retry returns the unchanged command and a grant that verifies for its action, operation, node, generation and command hash. |
| Readback | Neither the single snapshot, the list nor the recovery view is returned on commit error. |
| [Recovery](../../internal/machines/snapshot_recovery.go) | An interrupted publication query previously returned a snapshot with actions. The store now discards the entire view. Restoring the fixture table and retrying returns the original snapshot and its eligible delete action. |

Deletion admission retains the local reservation. The
[completion tests](s22-s24-snapshot-release-2026-12-14.md) cover release when
the node reports deletion.

## Verification

On macOS ARM64, Go 1.27.3 ran the snapshot, uncertain admission and
publication commit tests under the race detector. All 36 top-level cases passed
with no skips. All four focused tests passed three more times on a second
PostgreSQL 16.16 cluster. Both clusters used private Unix sockets.

Run the focused cases with `SHAPEBOX_TEST_DATABASE_URL` set to a disposable
PostgreSQL database. The interruption case temporarily renames a table in its
isolated migrated schema.

```sh
go test -p 1 -race -count=3 -tags integration \
  -run '^TestSnapshot((Admission|Delivery|Readback)CommitConfirmation|RecoveryInterruptedRead)$' \
  ./internal/machines
```

This is local store evidence. Installed host delivery, a VM restore and HTTP
responses were outside these tests.
