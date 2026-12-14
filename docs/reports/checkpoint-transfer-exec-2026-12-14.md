# Exec retirement under a scratch transfer hold, 14 December 2026

**The first completion, receipt replay and acknowledgement follow
different paths.** The [new test](../../internal/machines/transfer_exec_retirement_integration_test.go)
runs the [store transaction](../../internal/machines/exec_retirement.go)
behind the direct `machine_execs` deletion in the
[event rehearsal](checkpoint-transfer-events-2026-12-14.md). It uses
a disposable schema, synthetic completion data and a simulated helper
receipt. It runs no guest command.

The fixture obtains a two-entry retirement batch and authorizes it
before taking any hold. One legacy record stays outside the batch.

| Case | Outcome |
| --- | --- |
| Another connection locks the machine | The scratch trigger returns `55P03`. The first project watermark insertion rolls back. |
| A committed hold protects the machine | The scratch constraint returns `23514`. An earlier project watermark stays unchanged. |
| A test trigger inserts a hold after the first deletion | The second deletion hits the same scratch constraint. The first deletion, watermark change and injected hold all roll back. |
| Retry after release | The original receipt commits, both aged records disappear and the legacy record survives. The watermark reaches the command's rejection threshold. |
| A new hold follows completion | Replaying the same receipt returns the committed result without modifying any row. Acknowledgement succeeds and updates the retirement record. |

After each refusal, acknowledgement fails and the next delivery returns
the original batch. The fixture compares digests of complete exec,
watermark and retirement rows before and after each refusal. The
mid-batch hold is deliberate fault injection within the same transaction.
It makes no claim that another connection could acquire the lock between
the two deletions.

The scratch guard covers deletion. Receipt replay performs no deletion,
and acknowledgement updates `exec_helper_retirements`. The
[writer review](checkpoint-transfer-writers-2026-12-14.md) still needs
an explicit transfer policy for each path, including previously granted
work. No transfer, production trigger, migration or grant rule changed.

## Verification

Go 1.27.3 on macOS ARM64 ran seven tests three times under the race
detector from a clean archive at `62b94cdc7`. All 21 passed without
skips against PostgreSQL 16.16 over a private Unix socket. The catalog
contained zero machine test schemas before shutdown. The temporary
cluster was removed. Integration vet passed for native and Linux AMD64
targets. In a separate temporary archive, replacing the existing watermark
update with `DO NOTHING` made the retry check fail as expected.

Set `SHAPEBOX_TEST_DATABASE_URL` to an isolated disposable database and run

```sh
go test -p 1 -race -v -count=3 -tags integration -timeout=5m \
  -run '^Test(TransferFence.*|ExecRetirementBatchesReceiptAndAck)$' ./internal/machines
```
