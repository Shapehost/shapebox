# CKP-03 failure injection during checkpoint retry

On 14 December 2026 the [checkpoint store matrix](../../internal/checkpoint/durable_fault_linux_test.go)
exercised the same-host retry path after a resume attempt that never launched.
Earlier rows used that retirement as setup for a different node generation.
The new rows interrupt the retirement itself and follow the original node
generation through retry, exit, final retirement and collection.

## Local results

The Linux ARM64 run used Go 1.27.3, a private tmpfs in a network-isolated
container, two CPUs, a 128 MiB memory artifact and an adjacent checkpoint
generation. The [crash model](checkpoint-fsync-powerloss-injection-2026-11-18.md)
materializes the possible file and directory states and reopens the store.
Each row counts distinct states within that step and matrix.

| Step | Modeled power-loss states | I/O injections | States checked after injection or replay | Child process deaths |
| --- | ---: | ---: | ---: | ---: |
| Retire unlaunched attempt | 29 | 9 | 79 | 2 |
| Claim retry | 16 | 9 | 58 | 2 |
| Record running runtime | 16 | 9 | 58 | 2 |
| Record exit | 16 | 9 | 58 | 2 |
| Retire after disposal proof | 16 | 9 | 58 | 2 |
| Collect with disposal proof | 152 | 54 | 953 | 0 |
| **Total** | **245** | **99** | **1,264** | **10** |

The six retry rows had zero violations. The injections covered `EIO` and
`ENOSPC` before writes, syncs and namespace changes, plus `EIO` after a
namespace change. The [child process](../../internal/checkpoint/fault_boundary_test.go)
received `SIGKILL` after syncing the temporary owner and, separately, after
renaming it. Those runs preserved the kernel page cache.

- Before rename the previous owner remained visible. After rename the new
  owner was visible. Reopening and replaying converged to the exact expected
  owner, preserved the adjacent generation and removed orphan temporaries.
- A committed claim provided no new launch authority on replay. The retired
  predecessor could not claim again. An exit dated a nanosecond before the
  predecessor retirement was refused.
- Memory remained present until retirement and collection. A disposal proof
  referring to a different predecessor could not collect the payload.
  Collection replay preserved the receipt time and disposal references.

## Reproduction and limits

Run from the repository root on Linux with a private checkpoint test parent.
The expression includes ordinary and transition claims as controls. The table
counts only the new retry rows. The existing 24 process-death cases, directory
barrier replay, observing hook and generation bound passed separately.
`go vet ./internal/checkpoint` passed for both Linux ARM64 and macOS ARM64.

```sh
go test -count=1 -timeout 12m -v ./internal/checkpoint \
  -run '^TestCheckpoint(PowerLoss|IOErrorInjection)AtEveryDurableBoundary$/^(retry|ordinary|transition)$/^(unlaunched-retire|retry-.*|claim|transition-claim)$|^TestCheckpointRetryOwnerProcessDeath$|^TestOwnershipRetiredAttemptCannotReplayAfterRetry$'
go test -count=1 -timeout 12m -v ./internal/checkpoint \
  -run '^Test(CheckpointProcessDeathAtEveryDurableBoundary|ReplayReportsSuccessOnlyAfterADirectoryBarrier|DurableSeamObservingHookPreservesBehaviour|OwnershipRetryGenerationBoundAndHistory)$'
```

[CKP-03](../security/findings-register.md#ckp-03) remains open. The tests
exercise local store ordering using fixture receipts. Installed helper and
VMM interruptions under load, actual storage faults and hardware power loss
still require the [installed fault gates](../runbooks/checkpoint-fault-gates.md)
and the separate power-loss drill. No runtime behavior changed.
