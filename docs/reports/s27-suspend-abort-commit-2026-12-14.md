# Suspend failure and abort confirmation, 14 December 2026

At `de89f93ae`, replaying a suspend failure could return true alongside a
commit error. Abort admission, authorization and final refusal also
returned operations, grants or replay flags before confirmation.

At `d3b1a03ab`, the [failure reporter](../../internal/machines/checkpoint_suspend_failure.go)
and [abort store](../../internal/machines/checkpoint_suspend_abort.go)
return the original error with empty results and false replay flags on
commit failure. A lost acknowledgement leaves the outcome uncertain.
Retry with the same admission key or the identical failure or refusal.

## Database checks

The [integration fixture](../../internal/machines/checkpoint_suspend_abort_commit_integration_test.go)
uses a [PostgreSQL driver wrapper](../../internal/machines/release_commit_integration_test.go)
to report an error after either a real rollback or a successful commit.

- The failure report retains its original timestamp on replay. The
  operation, reservations and machine state stay unchanged.
- Abort admission rolls back cleanly. After a successful commit, retrying
  the key recovers the same abort operation with one request event and
  one audit record.
- A confirmed grant identifies the admitted operation and command.
  Both unconfirmed grant responses are empty.
- A rolled-back refusal leaves the checkpoint in `suspend_aborting`.
  Once the refusal commits, the checkpoint moves to
  `suspend_recovery_required` and retains both reservations. Interrupted
  replay leaves exactly one operation transition and one runtime observation.

Both new regression tests failed on the original code. A clean export
of `cb92dc81b` with the changes in `d3b1a03ab` passed all 33 top-level
runs in 45.882 seconds with race detection. Integration vet passed.
The runs used macOS ARM64, Go 1.27.3 and PostgreSQL 16.16. Both
disposable clusters stopped.

Set `SHAPEBOX_TEST_DATABASE_URL` to an isolated test database.

```sh
go test -p 1 -race -v -count=3 -tags integration -timeout=5m \
  -run '^TestCheckpointSuspend(Abort|Failure)' ./internal/machines
go vet -p 1 -tags integration ./internal/machines
```

Only the fixture enabled suspend abort. The deployment default and
[installed qualification requirements](../design/checkpoint-post-pause-recovery.md)
are unchanged. See also the [probe and observation checks](s27-suspend-recovery-commit-2026-12-14.md).
