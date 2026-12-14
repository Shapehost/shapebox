# Historical checkpoint collection retries, 14 December 2026

The [collection store](../../internal/machines/checkpoint_collect.go) previously
returned a collection command or signed grant alongside a failed transaction
commit. An unconfirmed replay could also report success through its replay
flag. The store now returns empty results and a false replay flag on commit
errors. Retry admission with the same key to recover the operation.

The [new regression](../../internal/machines/checkpoint_collect_commit_integration_test.go)
uses two checkpoint generations. The successor stays suspended in one case
and resumes in the other. Both reproduced the original issue.

| Interruption | Database state and retry |
| --- | --- |
| Roll back admission | The historical checkpoint stays in the `running` state with no collection operation or additional audit event. |
| Lose admission and replay acknowledgements | The checkpoint moves to `collecting` with one operation and one additional audit event. The confirmed replay returns that operation. |
| Roll back grant authorization or lose its acknowledgement | No grant is returned. A successful retry verifies against the collection scope, command hash, node, node generation and operation ID. |

Both checkpoint reservations stay held through authorization. The current
machine keeps its desired state, observed state and operation ID. The
[existing completion cases](../../internal/machines/checkpoint_collect_integration_test.go)
check release of the historical reservation and retention of the release
receipt through final deletion.

## Verification

The running and suspended cases each passed three times with no skips under
the Go 1.27.3 race detector on macOS ARM64. Each used a fresh migrated schema
on disposable PostgreSQL 16.16 over a private Unix socket.

Run the focused case with `SHAPEBOX_TEST_DATABASE_URL` set to a disposable database.

```sh
go test -p 1 -race -count=3 -tags integration \
  -run '^TestCheckpointCollectCommitConfirmation$' ./internal/machines
```

These tests use synthetic runtime and cleanup receipts. Installed guest
continuity and physical removal of backing files require separate evidence.
