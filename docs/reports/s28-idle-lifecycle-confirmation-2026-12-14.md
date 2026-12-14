# Idle policy and suspension retries, 14 December 2026

A failed commit acknowledgement leaves the caller uncertain whether a write
persisted. Read the current idle policy before acting on its deadlines. Retry
a suspend or resume request with its original key to recover the admitted
operation.

The [store tests](../../internal/machines/idle_policy_commit_integration_test.go)
reproduced populated policy reads and updates, a positive suspend replay flag
and a populated resume result alongside errors. The store now withholds these
results until commit succeeds. These checks complement the earlier
[wake retry and queued action tests](idle-wake-authority-2026-12-14.md).

| Interrupted action | State checked after retry |
| --- | --- |
| [Read and update policy](../../internal/machines/idle.go) | Rollback left the pre-existing lease and no deadlines. Retrying a committed update preserved the activity time, both deadlines, lease ID and expiry. |
| [Controller suspension](../../internal/machines/idle_reconcile.go) | Only one checkpoint, suspension operation and audit event persisted. Idle expiry recorded `idle`. When both limits expired, `max_runtime` took precedence. |
| [Explicit suspension](../../internal/machines/checkpoint.go) | A new request retained one checkpoint and one audit event across retries. A replay taking over an idle suspension changed its reason to `user` only after commit. Automatic wake then returned `resume_required`. |
| [Explicit resume](../../internal/machines/checkpoint_resume.go) | A rollback left no resume operation. Lost acknowledgements and retries preserved one operation ID and one additional audit event for the same checkpoint. |

## Verification

On macOS ARM64, Go 1.27.3 ran the five focused tests three times under the
race detector. All 15 runs passed without skips against PostgreSQL 16.16 on
a private Unix socket. Each case used a fresh migrated schema.

Run the focused cases with `SHAPEBOX_TEST_DATABASE_URL` set to a disposable database.

```sh
go test -p 1 -race -count=3 -tags integration \
  -run '^TestIdle.*CommitConfirmation$' ./internal/machines
```

These fixtures use synthetic checkpoint receipts. They do not measure installed
guest clock correction, vsock reconnection, session recovery or power loss.
