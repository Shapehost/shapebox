# Overlapping session history collection, 14 December 2026

**Scope is control-plane metadata.** The [database test](../../internal/machines/session_retention_overlap_integration_test.go)
checks [BRW-05](../security/findings-register.md#brw-05) for file transfers,
terminals, desktops and previews. It uses canceled, undispatched transfers.
It creates no guest spool and measures no payload deletion.
[SNP-17](../security/findings-register.md#snp-17) remains open. See the
[separate natural retention exercise](m3-file-stream-retention-2026-11-14.md)
for physical removal of one owned guest spool.

## Overlapping batches

Each fixture kept one active record and aged three ended records by 34,
33 and 32 days under the [30-day default](../session-record-retention.md).
PostgreSQL confirmed that both workers were waiting on the same project
admission lock before the test released it. The first worker selected
the oldest record. The second had already selected the oldest two.

The database driver returned the same commit error for both outcomes of
the first worker. Its reported count stayed zero. The second worker
rechecked the selected rows under the lock.

| First transaction | Second worker's confirmed count | Records pruned across both workers | Next two passes |
| --- | ---: | ---: | --- |
| Rolled back | 2 | 2 | 1 then 0 |
| Committed, reply lost | 1 | 2 | 1 then 0 |

In each case the third eligible record survived until the next pass.
Pruned records lost their bodies and child rows, retained one tombstone
with the matching request key digest and refused key reuse. The active
key still returned its original record. In a temporary Go overlay, counting
the original selection instead of the rows remaining under lock made the
file-transfer lost-reply case fail with two reported instead of one.

## Reproduction

The following selection ran three times under the race detector on macOS
ARM64 with Go 1.27.3 and disposable PostgreSQL 16.16. It includes the
[partial-pass test](../../internal/machines/session_retention_retry_integration_test.go)
and [download cleanup and retention](../../internal/machines/file_stream_membership_integration_test.go).
Set `SHAPEBOX_TEST_DATABASE_URL` to an isolated test database.

```sh
go test -tags=integration -race -v -count=3 -shuffle=on \
  -run '^Test(SessionPruneOverlappingBatches|SessionPruneRetryAfterPartialPass|FileTransferDownloadRegrantAndRetention)$' ./internal/machines
```
