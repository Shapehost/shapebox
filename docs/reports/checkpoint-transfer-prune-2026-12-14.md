# Session pruning during a transfer hold, 14 December 2026

**A bounded page can advance even when every record is held.** In the
[disposable PostgreSQL rehearsal](../../internal/machines/transfer_prune_selection_integration_test.go),
the existing oldest-first selector twice hit the same held prefix and
pruned zero records. A test selector advanced past that prefix and the
existing deletion transaction pruned both eligible records on another
machine in the same project.

## Selection and retry

Each of the terminal, desktop, preview and file transfer cases used a
48-hour retention period and the [scratch hold](checkpoint-transfer-events-2026-12-14.md)
on a schema with all 102 migrations. The second eligible file transfer
used the legacy expiry path with no end timestamp.

1. Fix the cutoff using the database clock. Materialize up to two
   candidates in production retention order before checking holds.
   Three held records share one timestamp across the page boundary.
   Continue after the last examined timestamp and ID when a page
   contains only held records.
2. Select the first eligible record on the next page. Add a hold before
   deletion. The scratch trigger refuses the stale selection, leaving
   child counts intact and no tombstone. Keep the prior cursor.
3. Release that hold and retry from the prior cursor. The transaction
   removes one record and its children. Replaying the same deletion
   after a simulated lost response removes zero and leaves one
   tombstone. Continue to the second eligible record.
4. Release the original hold behind the cursor. Restart from the
   beginning and prune all three records in ID order. Five tombstones
   remain and the 24-hour-old record survives.

## Limits

The test caps candidate rows per page and sends one ID per deletion
transaction. It places no bound on underlying scans, sorting, lock wait
or total sweep duration. A production design still needs a cursor
lifetime and restart policy, fairness under sustained changes, lock-order
review and a workload measurement. The test introduces no migration,
scheduler change or production hold.

## Verification

Go 1.27.3 on macOS ARM64 ran all five machine transfer fence tests
three times with race detection against a temporary PostgreSQL 16.16
cluster. The source was `5a7a16c83` with the new test from `d0b0716a4`.
All 15 passed without skips. Integration vet passed for native and Linux
AMD64 targets. In a separate source copy, removing the ID from the seek
comparison skipped the third held record. All four cases failed on the
second page as expected. The temporary clusters were removed.

With `SHAPEBOX_TEST_DATABASE_URL` selecting a disposable database, run

```sh
go test -p 1 -race -v -count=3 -tags integration -timeout=5m \
  -run '^TestTransferFence' ./internal/machines
```
