# Snapshot and publication commit confirmation, 14 December 2026

Before the fix, four PostgreSQL tests rolled back at commit and still received
a populated result alongside the error. The affected operations were snapshot
deletion, publication collection and cancellation before and after dispatch.

The store now withholds the result and replay flag on commit errors in
`CompleteSnapshot`, `CompletePublicationCollection` and `CancelPublication`.
The original request or node receipt remains the retry key. Snapshot capture
shares the same completion method and has its own regression case.

The [integration tests](../../internal/machines/snapshot_release_commit_integration_test.go)
inject a rollback, a commit with a lost acknowledgement and a replay with a
lost acknowledgement. An exact retry then returns the confirmed receipt.
The tests query the database at every step.

| Path | State after the write commits |
| --- | --- |
| Snapshot capture | Ready with the disk reservation held |
| Snapshot deletion | Deleted with the disk reservation released |
| Publication collection | Collection recorded and remote reservation released |
| Cancellation before dispatch | Remote and staging reservations and source reference released |
| Cancellation after dispatch | Cancellation pending with all three holds intact |

## Verification

Go 1.27.3 on macOS ARM64 ran against two disposable PostgreSQL 16.16 clusters
on private Unix sockets. Each fixture used a fresh migrated schema. All five
scenarios passed under the race detector alongside four existing lifecycle
tests for capture and deletion, publication cancellation and outbox rollback,
and collection. All five passed three more times on the second cluster.

```sh
go test -p 1 -race -tags integration -count=3 \
  -run '^Test(SnapshotDelete|SnapshotCapture|PublicationCollection|PublicationCancellation)CommitConfirmation$' \
  ./internal/machines
```

Set `SHAPEBOX_TEST_DATABASE_URL` to a disposable database for this command.
The audit and machines unit suites also passed in a clean source export with
the changes applied. Neither installed VMs nor external object stores were
involved in these checks.

## Quota changes during collection

The [concurrency test](../../internal/machines/publication_collection_quota_integration_test.go)
blocks the collector's final reservation write. PostgreSQL confirms via
`pg_blocking_pids` that a request to reduce remote quota to zero and a
replacement publication are both waiting before the write can finish.

Rollback kept the original charge and both requests failed. After a commit
with a lost acknowledgement, exactly one request succeeded. Both outcomes
occurred in each run. Retrying the collection left the stored quota intact
and only the successful replacement held remote space, staging space and
a source reference. A temporary Go overlay that disabled the remote usage
check on quota reduction made the rollback and publication-first cases fail.

All three tests below passed three times without skips on Go 1.27.3,
macOS ARM64 and disposable PostgreSQL 16.16. The collector report was
synthetic. Installed collection remains open.

```sh
go test -p 2 -race -tags integration -count=3 \
  -run '^TestPublicationCollection(QueuedQuotaChanges|CommitConfirmation|WaitsForLastRestoreReceipt)$' \
  ./internal/machines
```
