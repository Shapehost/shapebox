# Checkpoint history after stopped-disk restarts, 14 December 2026

S28 and CKP-26 cover several different histories. The [first checkpoint report](m5-managed-checkpoint-2026-11-14.md) described the initial fresh-machine limit. The [later installed test](m5-cold-owner-lifecycle-2026-11-15.md) covered an explicitly recovered disk owner after source collection. The new tests at `86052e78f` cover control-plane admission and the host's read-only verification of collected history. They use synthetic runtime observations and do not boot a VM.

## Supported and refused histories

| History | Result | Evidence |
| --- | --- | --- |
| Create, then two Suspend/Resume cycles | Accepted locally | PostgreSQL control case. Both manifests kept the initial disk owner and guest boot ID. |
| Create, one or two ordinary Stop/Start cycles, then two Suspend/Resume cycles | Accepted locally | Each Start advanced generation and named its stopped predecessor. Both warm cycles kept the last synthetic boot ID and the original disk owner. Linux separately joined the ordinary stopped intervals to the checkpoint source. |
| Stop after those warm cycles, then request ordinary Start while both checkpoint reservations remain held | Refused | Each case returned a conflict. The Start count and two holds stayed unchanged. Typed cleanup named the latest runtime and both pins, completed the deletion and released the machine and checkpoint holds. |
| Explicit recovery, Stop, Start before collecting the old source | Refused | The existing cold-owner test also rejected a missing or changed collection receipt and a revoked artifact policy without allocating a Start. |
| Explicit recovery, Stop, collect old source, Start, then two warm cycles and final cleanup | Accepted in the existing bounded installed run and rerun locally with synthetic observations | The recovered owner and its receipt anchor survived both cycles. The helper also refused missing source collection, changed anchor fields and a missing stopped parent. |
| Ordinary restart records with a missing launch, missing predecessor stop, conflicting command or owner, checkpoint exit substituted for stop, unrelated final start or resumed runtime substituted for ordinary start | Refused during host verification | The verifier needs a consistent restart chain ending at the non-resumed checkpoint source. |

An ordinary **Start** boots retained disks. **Resume** uses a saved execution checkpoint. Neither a checkpoint exit nor collection of the old source stands in for the ordinary predecessor's stop receipt. The [Start](../../internal/machines/restart.go) and [Suspend](../../internal/machines/checkpoint.go) admission paths both refuse an existing generation of 1,024 or higher. That ceiling is a source constraint. This test exercised at most two ordinary starts and two warm cycles per history.

## Verification

The [Linux regression](../../internal/hostruntime/checkpoint_restart_ancestry_linux_test.go) reproduced four cases where the [history verifier](../../internal/hostruntime/checkpoint_cold_origin_manager.go) accepted inconsistent inputs. Those cases used a different disk owner, a checkpoint interval in place of a stop, a disconnected final start and a resumed operation in place of that start. The verifier now refuses all four. This is a read-only check after collection. Launch, reservation and deletion permissions are unchanged.

The [PostgreSQL test](../../internal/machines/checkpoint_restart_ancestry_integration_test.go) ran twice under the race detector with the [cold-owner lifecycle](../../internal/machines/checkpoint_cold_lifecycle_integration_test.go) and origin binding tests. All six top-level executions passed in 13.501 seconds with Go 1.27.3 on ARM64 macOS and disposable PostgreSQL 16.16. The cluster was stopped and removed. Twelve Linux ARM64 tests ran twice in a local network-disabled container. All 24 top-level executions passed without skips. Linux ARM64 go vet passed for both packages with the integration tag.

Repeat with an isolated test database and the [Linux hostruntime test environment](../testing/hostruntime-test-environment.md).

```sh
go test -race -tags integration -count=2 -run '^Test(CheckpointAfterStoppedDiskRestarts|CheckpointColdOwnerLifecycle|ColdOriginRestartCommandBinding)$' ./internal/machines
go test -count=2 -run 'TestCollectedCheckpoint|TestColdOrigin|TestCheckpointColdOrigin|TestColdRestartCheckpointShutdownProvenance|TestDeletedRestartDrainRequiresCompleteExactTerminalChain|TestCheckpointCollectFinalCleanupDrain' ./internal/hostruntime
```

Installed proof for the ordinary mixed histories remains open. A dedicated run must observe a new boot at each ordinary restart, retained disk markers, the same boot and live process state through warm resumes, and complete final cleanup. Direct suspend of a recovered owner without the tested Stop/Start sequence, arbitrary interleavings, interrupted helpers, active I/O and off-host durability receive no new credit. The [bounded M5-04 result](m5-private-preview-idle-wake-2026-11-15.md) is unchanged.

## Source collection receipt after restart, 15 December

The [recovered owner test](../../internal/machines/checkpoint_cold_lifecycle_integration_test.go)
changed the collection completion time by one microsecond after the
ordinary restart and again after the first warm resume. The replacement
receipt still passed the origin validator with its own digest. Each
running command pinned the original digest.

Both Suspend requests returned a conflict. Neither allocated an operation
or changed the set of held checkpoint IDs. Restoring the original receipt
allowed the same request key to complete each cycle. Both manifests kept
the restart's new synthetic boot ID and the recovered disk owner while
naming their immediate source command. Final cleanup released all holds.

A temporary Go overlay removed the origin digest comparison in
[admission](../../internal/machines/checkpoint_cold_origin.go). The test
caught the first incorrect acceptance. With the production code at
`ee08169f8`, both tests below passed three times without skips on macOS
ARM64 with Go 1.27.3 and disposable PostgreSQL 16.16 over a private Unix
socket. Each temporary server stopped and its directory was removed.
Set `SHAPEBOX_TEST_DATABASE_URL` to an isolated test database to repeat.

```sh
go test -race -tags integration -count=3 -v \
  -run '^Test(CheckpointColdOwnerLifecycle|CheckpointAfterStoppedDiskRestarts)$' ./internal/machines
```

CKP-26 still needs installed mixed-history evidence. The test uses
synthetic observations and makes no guest boot or disk reclamation claim.
