# Checkpoint deletion and resume disposal confirmation, 14 December 2026

At `c6ac6338b`, a commit error could accompany a delete operation, cleanup
grant, failure replay flag, disposal operation, preparation request or
execution grant. A caller could mistake the provisional result for a
confirmed action. The database may have rolled back or committed.

At `9491eded6`, [checkpoint deletion](../../internal/machines/checkpoint_cleanup.go),
[resume failure reporting](../../internal/machines/checkpoint_resume_failure.go),
[disposal](../../internal/machines/checkpoint_resume_disposal.go) and
[disposal delivery](../../internal/machines/checkpoint_resume_disposal_delivery.go)
return empty values and false replay flags on commit errors. Retry the
same admission key or exact report. Read the stored operation to
reconcile a lost acknowledgement.

## PostgreSQL checks

The [integration fixture](../../internal/machines/checkpoint_cleanup_commit_integration_test.go)
uses a [driver wrapper](../../internal/machines/release_commit_integration_test.go)
to report an error after rollback or commit.

- Both suspended and damaged deletion paths recover one operation,
  audit entry and request event after an interrupted replay. Admission
  keeps the checkpoint reservation. A suspended machine has a cleanup
  command. The D4 damage case transfers quota attribution to the platform
  and issues no cleanup command.
- An identical resume failure keeps its recorded time. Only a confirmed
  replay returns true.
- Retired resume disposal keeps the project disk charge through
  preparation and authorization. A rolled-back authorization creates no
  execution row. The committed execution survives a lost acknowledgement
  and an interrupted retry as one row. The confirmed terminal receipt
  reduces the charge by exactly the retired copy's budget.

All three new regression tests failed on `c6ac6338b`. A clean export
with the changes in `9491eded6` passed 45 top-level runs under race
detection in 77.244 seconds. Integration vet passed. The runs used
macOS ARM64, Go 1.27.3 and PostgreSQL 16.16. Both disposable clusters
stopped.

Use an isolated PostgreSQL database for `SHAPEBOX_TEST_DATABASE_URL`.

```sh
go test -p 1 -race -v -count=3 -tags integration -timeout=5m \
  -run '^Test(CheckpointDelete|CheckpointResumeFailure|ResumeDisposal|ManagedCheckpointCleanup|CheckpointDamageFenceOperatorClassToPlatformAccount)' ./internal/machines
go vet -p 1 -tags integration ./internal/machines
```

The tests used synthetic helper receipts. They do not establish removal
of files on installed hosts or physical disk reclamation.
