# Ordinary cleanup and repair retries, 14 December 2026

The [repair fixture](../../internal/machines/checkpoint_ordinary_cleanup_integration_test.go)
recorded six grants for two executions before this change. The test lost
the acknowledgement for the initial execution and its exact retry, then
recovered the grant. It repeated that sequence for an explicit repair.
Each successful authorization consumed another entry in the shared
16-entry grant history.

The [cleanup store](../../internal/machines/checkpoint_ordinary_resume_cleanup_delivery.go)
and [repair store](../../internal/machines/checkpoint_ordinary_cleanup_repair.go)
now reuse the latest matching grant while it remains valid. Each path
rechecks the node, issuer, command, status and preparation first. The
signature must verify under the current signing key for the specific
execution and issuing operation. The original cleanup and its repair use
different issuing operations and share one history.

| Stage | Checks |
| --- | --- |
| Selection | Failed commits withhold the cleanup or repair operation before work and after completion. |
| Preparation | A rollback leaves no preparation. A lost acknowledgement leaves a recorded request. Neither error returns a request or grant. |
| Repair admission | An exact retry returns the committed repair. One repair row and one additional audit event persist. |
| Authorization | No grant is returned on commit error. Confirmed retries return the recorded signatures, with two entries in total for the initial execution and repair. Revoked membership prevents authorization. |
| Completion | A verified receipt releases the machine and checkpoint reservations. An earlier valid terminal receipt can supersede an outstanding repair. |

## Verification

The interrupted authorization fixture passed with two recorded grants at
`7058f2318`. The ordinary cleanup and interrupted completion cases also
passed under the Go 1.27.3 race detector on macOS ARM64. Each fixture used a
fresh migrated schema on disposable PostgreSQL 16.16 over a private Unix socket.

Run the five scenarios with `SHAPEBOX_TEST_DATABASE_URL` set to a disposable database.
Each waits for the recovery grant drain.

```sh
go test -p 1 -race -count=1 -tags integration -timeout=10m \
  -run '^TestOrdinaryResumeCleanup' ./internal/machines
```

This evidence covers local database transactions with synthetic cleanup
receipts. Installed file removal and guest recovery require separate tests.
