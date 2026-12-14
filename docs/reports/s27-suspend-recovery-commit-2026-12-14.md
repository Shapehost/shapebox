# Suspend recovery after a missing commit acknowledgement, 14 December 2026

At `8a7dcc613`, a rollback returned a populated probe and grant alongside
the error. Recording either a paused source or a lost owner returned a
populated observation even when the transaction rolled back. The
[HTTP handler](../../internal/httpapi/checkpoints.go) already discarded
these results on error.

At `593261006`, the [store](../../internal/machines/checkpoint_suspend_recovery.go)
returns empty results and a false replay flag on a commit error. The caller
can retry the same probe request or resubmit the exact observation. The
error alone cannot tell the caller whether PostgreSQL committed.

## Local verification

The [integration test](../../internal/machines/checkpoint_suspend_recovery_commit_integration_test.go)
uses a [driver fixture](../../internal/machines/release_commit_integration_test.go)
to roll back or commit the real transaction before reporting an error.
It repeats the missing acknowledgement during replay and then retries
through the ordinary store.

- Rollback leaves no probe or observation for the attempted write. Machine
  state, reservations and operation status stay unchanged.
- After a committed probe loses its acknowledgement, the existing
  challenge survives both the interrupted retry and the confirmed retry.
- A paused, unpublished source retains the recorded observation without a
  lifecycle change or checkpoint observation event.
- A lost owner moves the checkpoint and machine into recovery. Exactly one
  runtime observation event for that checkpoint remains after replay.

On macOS ARM64, Go 1.27.3 and disposable PostgreSQL 16.16 ran five tests
three times with race detection. All 15 runs and integration vet passed.
The original regression run failed for both classes. Both clusters stopped.

```sh
# Set SHAPEBOX_TEST_DATABASE_URL to an isolated test database.
go test -p 1 -race -v -count=3 -tags integration -timeout=5m \
  -run '^TestCheckpointSuspendRecovery' ./internal/machines
go vet -p 1 -tags integration ./internal/machines
```

This covers the store's transaction boundary. Independent host fencing
and installed recovery on another machine still require L18.
