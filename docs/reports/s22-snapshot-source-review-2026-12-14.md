# Snapshot delivery and recovery review, 14 December 2026

A [three-operation queue](../../internal/machines/snapshot_queue_conflict_integration_test.go)
exposed an inconsistency in deletion delivery. In an isolated database the
test changed the first deletion's command and recomputed its digest. Each
variant retained the original operation, snapshot and manifest pin.
Replaying admission at `d366393c9` returned all three altered commands.

| Change at `d366393c9` | Poll and grant |
| --- | --- |
| Substitute the other machine | Returned the altered deletion and issued a grant |
| Use an absent machine | Returned a database lookup error and blocked independent work |
| Increment the assignment epoch | Returned the altered deletion and issued a grant |

At `943d38008` the [store](../../internal/machines/snapshot_delivery.go)
derives a deletion from the captured command and manifest. Only the action,
operation ID, manifest pin and issuance time change. Retrying the admission
or requesting a grant for any of the three changed commands now returns a
conflict. A poll returns the other machine's capture. The second deletion
on the original machine stays behind the first. Restoring the command
restores the original queue order. The source machine can still move or
be deleted after capture.

## Checks on the earlier changes

- `598cfb1aa` and `3c7f34f27` select the oldest pending operation for each
  stored source and release conflicting locks before checking another
  source. The [limit test](s22-snapshot-queue-limit-2026-12-14.md)
  reached source 512 after 511 undecodable commands within 17 transactions.
  This bound applies to the malformed commands in that test. Locked
  authority checks can require a fresh transaction per candidate. The
  concurrent test verified both commit and rollback of a machine state change.
- `4b57b7693` compares the result and receipt with their original transition
  times. The [replay tests](s22-snapshot-replay-queue-2026-12-14.md) still
  refuse all 14 damaged histories and preserve the original capture receipt
  after deletion.
- `57b7cc20c` uses the same export command and verification receipt decoders
  in recovery and restore admission. The [receipt test](../../internal/machines/snapshot_recovery_receipt_integration_test.go)
  confirmed that a damaged command, digest or receipt, an oversized receipt
  and a staging release receipt each prevent a new restore. The existing
  import and its charge stay visible.

## Reproduction

The test host ran Go 1.27.3 on macOS ARM64 with disposable PostgreSQL
16.16 databases on loopback. On an export of `d6252b9e9` with the two
files from `943d38008`, 38 top-level snapshot tests passed in 41.924 seconds
without skips. Integration vet and the machine and audit unit tests passed.
A clean export of `943d38008` passed three runs of the five selected tests
in 16.875 seconds with no skips. All temporary clusters stopped.

Set `SHAPEBOX_TEST_DATABASE_URL` to an isolated test database.

```sh
go test -p 1 -race -v -count=1 -tags integration -run '^TestSnapshot' ./internal/machines
go test -p 1 -race -v -count=3 -tags integration \
  -run '^TestSnapshot(NextAfterBlockedDeletion|Queue|ReceiptReplay|RecoveryNeedsVerifiedExportReceipt)' ./internal/machines
go vet -p 1 -tags integration ./internal/machines
go test -p 1 -count=1 ./internal/machines ./internal/audit
```

These store tests used synthetic data. They do not establish installed
queue progress, guest restore behavior or recovery after a node restart.
