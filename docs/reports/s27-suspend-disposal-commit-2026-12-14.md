# Suspend residue disposal after a missing commit acknowledgement, 14 December 2026

At `d7237ade4`, the store returned unconfirmed disposal operations, replay
flags and grants alongside transaction errors. Operator reads could also
return an unconfirmed terminal receipt.

At `49d5818b7`, [disposal admission, delivery, authorization and readback](../../internal/machines/checkpoint_suspend_residue_disposal.go)
return empty values with the original error if the commit fails. An
admission retry must use the same key. The caller can repeat the read
to recover the confirmed operation and any recorded receipt.

## Local verification

The [integration fixture](../../internal/machines/checkpoint_suspend_residue_disposal_commit_integration_test.go)
starts with a recorded owner loss and held reservations. Its
[driver wrapper](../../internal/machines/release_commit_integration_test.go)
injects an error after a real rollback or commit.

- Rollback leaves no operation, request event or accepted audit record.
  After a successful commit, an interrupted replay and a confirmed retry
  preserve one operation, one request event and one audit record.
- A failed node read returns no work. The confirmed retry delivers the
  admitted command, and a confirmed grant identifies its digest and operation.
- After the simulated helper completes disposal, a confirmed operator
  read returns the same receipt. The machine and checkpoint reservations
  and machine state stay unchanged.

The new test failed on the original code. A clean export of `d7237ade4`
with the changes in `49d5818b7` passed 18 top-level race-enabled runs in
24.149 seconds and integration vet on macOS ARM64, Go 1.27.3 and
PostgreSQL 16.16. Both disposable clusters stopped.

Use an isolated test database for `SHAPEBOX_TEST_DATABASE_URL`.

```sh
go test -p 1 -race -v -count=3 -tags integration -timeout=5m \
  -run '^TestCheckpointSuspendResidueDisposal' ./internal/machines
go vet -p 1 -tags integration ./internal/machines
```

These tests verify control-plane records. No host files were removed
and no installed helper or second host participated.
