# Publication retention and collection retries, 14 December 2026

A collector must stop on a database error, even if the request may have
committed. Before this change the store could return the first page and the
collection plan alongside a rollback error. The same issue affected tombstone
reads, deletion requests, revocation, reassignment and progress reports.

The [fixture](../../internal/machines/release_commit_integration_test.go)
can now allow collector reporting and candidate selection to commit, then
interrupt the transaction that assigns the attempt. The tests cover rollback
and successful commit with a lost acknowledgement.

| Action | Confirmed behavior |
| --- | --- |
| [Request deletion or revoke it](../../internal/machines/publication_retention.go) | No tombstone result or positive replay flag on commit error. Retrying the same key records one audit event in total for that action. |
| [Reassign collection](../../internal/machines/publication_collection_reassign.go) | A rollback keeps the original collector. An exact retry after lost acknowledgement returns the assignment from node A to node B with no duplicate audit event. |
| [Dispatch collection](../../internal/machines/publication_collection_scale.go) | Rollback leaves collection unstarted. A lost acknowledgement after commit consumes attempt 1. Neither error returns a page or plan. The next successful dispatch issues attempt 2. |
| Read subsequent pages | The store withholds the protector page when its transaction fails to confirm. |
| Record progress | Retrying the same progress for the current attempt returns one durable progress report, even after losing both the write and replay acknowledgements. |

The remote reservation remains held through these actions. The
[completion tests](s22-s24-snapshot-release-2026-12-14.md) cover its release.

## Verification

The two focused tests each passed three times with no skips under the
Go 1.27.3 race detector on macOS ARM64. Each fixture used a fresh migrated
schema on disposable PostgreSQL 16.16 over a private Unix socket.

Run the [focused regressions](../../internal/machines/publication_retention_commit_integration_test.go)
and [multi-page case](../../internal/machines/publication_collection_scale_integration_test.go)
with `SHAPEBOX_TEST_DATABASE_URL` set to a disposable database.

```sh
go test -p 1 -race -count=1 -tags integration \
  -run '^TestPublication((Retention|CollectionDispatch)CommitConfirmation|CollectionPagedHandOutAndDurableProgress)$' \
  ./internal/machines
```

This is local control-plane evidence. The tests use synthetic collector
requests and do not perform installed object deletion or provider access.
