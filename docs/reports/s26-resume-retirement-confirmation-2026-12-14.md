# Resume retirement under interrupted commits, 14 December 2026

A retirement can remain pending after a failed acknowledgement. Reuse the
original request key to recover its state. A preparation or execution grant
is usable only after the store confirms its transaction.

The [regression](../../internal/machines/checkpoint_resume_retirement_commit_integration_test.go)
reproduced populated results alongside commit errors for admission,
preparation, execution authorization and helper refusal. The store now
withholds the result, any grant and any replay flag on commit failure.

| Path | Confirmed retry |
| --- | --- |
| [Administrator admission](../../internal/machines/checkpoint_resume_retirement.go) | One retirement row and one additional audit event survive retries. Rollback leaves neither. |
| [Preparation](../../internal/machines/checkpoint_resume_retirement_delivery.go) | The same unexpired request hash survives a lost acknowledgement. The preparation grant verifies against that request. |
| Execution authorization | Retrying the identical preparation produces one recorded execution. The grant verifies against that execution, its scope, operation, node and generation. |
| [Helper refusal before execution](../../internal/machines/checkpoint_resume_retirement_refusal.go) | Rollback leaves the retirement pending. A committed refusal restores the checkpoint to `resuming`, marks the retirement operation failed at revision one and replays the original refusal. |

Both branches preserve machine state, reservations and resume copy accounting.
The [completion cases](../../internal/machines/checkpoint_resume_retirement_integration_test.go)
cover release after a valid terminal retirement receipt.

## Verification

All 11 selected resume retirement and checkpoint collection tests passed
without skips under the Go 1.27.3 race detector on macOS ARM64. Both focused
branches passed three more times on a second disposable PostgreSQL 16.16
cluster. The fixtures used fresh migrated schemas and private Unix sockets.

Run the focused case with `SHAPEBOX_TEST_DATABASE_URL` set to a disposable database.

```sh
go test -p 1 -race -count=3 -tags integration \
  -run '^TestCheckpointResumeRetirementCommitConfirmation$' ./internal/machines
```

These tests model a claimed resume with synthetic receipts. They do not
establish installed helper execution, quarantine or physical cleanup.
