# Ordinary resume disposal and cleanup admission, 14 December 2026

At `148a26af8` both [disposal](../../internal/machines/checkpoint_ordinary_resume_disposal_integration_test.go)
and [source cleanup](../../internal/machines/checkpoint_ordinary_cleanup_integration_test.go)
returned an operation alongside an injected rollback error. At `92b95105a`,
[disposal admission](../../internal/machines/checkpoint_ordinary_resume_disposal.go)
and [cleanup admission](../../internal/machines/checkpoint_ordinary_resume_cleanup.go)
withhold the operation and replay flag until the transaction succeeds.
The delivery and completion implementations are unchanged.

## Retry checks

The [accounting helper](../../internal/machines/checkpoint_ordinary_admission_commit_integration_test.go)
captures machine and checkpoint reservation rows before admission. The
driver first rolls back, then commits the original request and an exact
replay while reporting a lost acknowledgement each time. Finally the
caller retries with the same key and receives the recorded operation.

- Rollback leaves no operation, command, request event or new audit entry.
- After commit there is one operation, one command, one
  `operation.requested` outbox event and one additional audit entry.
- The operation ID, stored command and outbox event ID stay unchanged
  across replay. The full machine and checkpoint reservations stay
  unchanged throughout admission.
- Each fixture continues with its normal preparation, execution and
  completion checks after the confirmed replay.

## Verification

At `92b95105a`, all seven tests matching `^TestOrdinaryResume(Cleanup|Disposal)`
passed without skips under the Go 1.27.3 race detector on macOS ARM64.
Both focused tests passed three additional times each. The two runs used
separate disposable PostgreSQL 16.16 clusters, private Unix sockets and
fresh migrated schemas. Integration vet and machine package race tests passed.

Run the focused checks against a disposable `SHAPEBOX_TEST_DATABASE_URL`.
Each test waits for the 35-second recovery grant drain.

```sh
go test -p 1 -race -count=3 -tags integration -timeout=12m \
  -run '^TestOrdinaryResume(Cleanup|Disposal)CommitFailure$' ./internal/machines
```

These tests exercise local transactions with synthetic recovery receipts.
They do not demonstrate installed guest recovery or removal of host files.
