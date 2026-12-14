# Prelaunch refusal and abort retries, 14 December 2026

A [PostgreSQL regression](../../internal/machines/checkpoint_prelaunch_commit_integration_test.go)
reproduced populated probe, refusal observation, abort operation and grant
results alongside commit errors. The [store](../../internal/machines/checkpoint_prelaunch.go)
now withholds the result, any signed grant and any replay flag on commit error.
A missing acknowledgement may follow a committed write.

| Stage | Retry evidence |
| --- | --- |
| Probe | Rollback leaves no probe. A committed challenge retains its hash across retries in the validity window. The confirmed probe grant verifies against that hash. |
| Observation | A rollback keeps the machine resuming. A committed observation changes it to `resume_refused` with one observed revision increment and one runtime observation event. An exact retry returns the original observation. |
| Abort | Reusing the original key returns one operation with one additional audit event. The confirmed grant verifies for the abort command and operation. Compute and disk remain held. |

The [existing abort tests](../../internal/machines/checkpoint_prelaunch_integration_test.go)
cover release on a valid completion, cleanup and the competing case where the
resume claim wins. The [node retry contract](../checkpoint-prelaunch-refusal.md)
is unchanged. After the observation commits, a fresh probe request may still
receive HTTP 409. This store test replays the original observation directly.

## Verification

All 11 selected checkpoint tests passed without skips under the Go 1.27.3 race
detector on macOS ARM64. The new regression passed three more times on a
second disposable PostgreSQL 16.16 cluster. Both clusters used private Unix
sockets and fresh migrated schemas.

Run the regression with `SHAPEBOX_TEST_DATABASE_URL` set to a disposable database.

```sh
go test -p 1 -race -count=3 -tags integration \
  -run '^TestCheckpointPrelaunchDeliveryCommitConfirmation$' ./internal/machines
```

These fixtures use synthetic runtime observations. They do not establish
installed host compatibility or guest recovery.
