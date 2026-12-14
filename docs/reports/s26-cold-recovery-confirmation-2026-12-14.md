# Cold recovery retries after an unconfirmed commit, 14 December 2026

A [PostgreSQL regression](../../internal/machines/checkpoint_cold_integration_test.go)
reproduced populated recovery results alongside errors on admission,
readback, command selection, authorization and completion. The store now
withholds those results and any replay flag on commit error. The caller
can retry with the original admission key or exact completion receipt.

Cold recovery still requires explicit acknowledgement of process state
loss. The fixture starts from a refused warm resume and a confirmed abort,
then changes the qualified node generation on the same host boot.

| Stage | State checked in PostgreSQL |
| --- | --- |
| [Admission](../../internal/machines/checkpoint_cold.go) | Rollback leaves compute released, disk and checkpoint held, and the original generation unchanged. Lost acknowledgements and retries leave one cold operation, one additional audit event and one generation increment. |
| [Delivery](../../internal/machines/checkpoint_cold_delivery.go) | The same command hash survives retry. One matching command receipt persists. The confirmed grant verifies against the new node generation and cold operation ID. |
| Completion | Rollback leaves the machine pending. The committed receipt records one running interval, one runtime observation and one operation transition event. A confirmed retry returns the original receipt and the command leaves the delivery queue. |
| Reservations | Compute, machine disk, source disk and checkpoint reservations stay held from admission through successful boot. Source cleanup remains a separate operation. |

## Verification

All 15 selected cold recovery, prelaunch and refusal tests passed without
skips under the Go 1.27.3 race detector on macOS ARM64. The regression passed
three more times on a second disposable PostgreSQL 16.16 cluster. Both clusters
used private Unix sockets and fresh migrated schemas.

Run the focused case with `SHAPEBOX_TEST_DATABASE_URL` set to a disposable database.

```sh
go test -p 1 -race -count=3 -tags integration \
  -run '^TestCheckpointColdRecoveryCommitFailure$' ./internal/machines
```

These fixtures use synthetic cold boot and cleanup receipts. Installed
guest boot, disk contents and physical cleanup remain outside this evidence.
