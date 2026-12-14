# Guest request retirement accounting, 14 December 2026

At `69d7b9121` the [retirement store](../../internal/machines/exec_retirement.go)
returned batches, grants, receipts and acknowledgements alongside commit
errors. Even an acknowledgement before the receipt returned the batch
with the conflict error. At `9b27566e1` those paths return empty results
on error. [Retention windows and batch limits](../exec-request-retention.md)
are unchanged.

The [PostgreSQL test](../../internal/machines/exec_retirement_commit_integration_test.go)
seeds two eligible records beside a legacy record and its audit event.
A separate connection checks the retained rows, project rejection floor
and helper receipt after each interruption.

| Interruption | Database outcome |
|---|---|
| Second entry becomes ineligible | First deletion and floor update roll back. Both records remain. |
| Completion rolls back | Both records remain with no receipt or project floor. |
| Completion commits but its reply is lost | Both eligible records are gone. The receipt and project floor match the batch. An exact retry returns the saved receipt. |
| Acknowledgement rolls back | The receipt remains pending. |
| Acknowledgement commits but its reply is lost | An exact retry returns the original receipt with acknowledgement. No batch remains to deliver. |

The legacy record and audit event survive each case. A different command
cannot acknowledge the batch and a changed completion time conflicts.
Only database behavior was exercised. The test did not remove files on
a node or run a helper.

The regression failed on the original code. A clean export of `ccc6aec21`
with `9b27566e1` applied passed 18 top-level race runs in 28.391 seconds
on macOS ARM64 with Go 1.27.3 and PostgreSQL 16.16. Integration vet and
the audit tests passed. Both temporary clusters stopped.

Use an isolated database for `SHAPEBOX_TEST_DATABASE_URL`.

```sh
go test -p 1 -race -v -count=3 -tags integration -timeout=5m \
  -run '^Test(ExecRetirement|TransferFenceExecRetirement|RetirementPendingLifecycle)' ./internal/machines
go vet -p 1 -tags integration ./internal/machines
go test -p 1 -count=1 ./internal/audit
```
