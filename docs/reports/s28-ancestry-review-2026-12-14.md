# S28 independent review of collected restart histories

On 14 December 2026 a second reviewer followed the [earlier restart work](s28-restart-ancestry-2026-12-14.md) at `86052e78f` through the [collected history verifier](../../internal/hostruntime/checkpoint_drain.go) and [deleted restart check](../../internal/hostruntime/persistent_restart_drain.go). The earlier change checked the last start when restart records were present. Removing the entire chain left no last start to check.

## Results

The [additional Linux cases](../../internal/hostruntime/checkpoint_restart_ancestry_linux_test.go) reproduced four inconsistent histories. Commit `b65b3d56d` changed the [predecessor check](../../internal/hostruntime/checkpoint_cold_origin_manager.go) to refuse them.

| Evidence | Prior behavior | Required result |
| --- | --- | --- |
| First source differs from the disk owner and all restart journals are absent | Accepted | Refuse even with a complete collection receipt |
| Two checkpoint sources each claim to precede every resume | Accepted | Require one initial source |
| Successor starts while its predecessor is still running | Accepted | Require stop, restart preparation and start in that order |
| First checkpoint claims generation three after a single ordinary restart from generation one | Accepted | Match the generation in the final start record |

The missing-journal and generation cases exercise the public verifier with collected metadata. Adding the matching generation-two journals and stopped parent restored all three intervals for the owner, restart and resume. The extra-source and overlap cases exercise the composition function directly. The check also requires the recovered owner and its restart records to agree on the cold origin. Uncertain timing after a host clock reversal can hold verification for review. The change grants no launch or deletion authority and performs no repair.

## Reproduction and limits

Use the [Linux test environment](../testing/hostruntime-test-environment.md) for the first command and a disposable loopback test database for the second.

```sh
go test -count=2 -run 'TestCollected|TestSettledSuspendBesideCollectedHistory|TestColdOrigin|TestCheckpointColdOrigin|TestColdRestartCheckpointShutdownProvenance|TestDeletedRestartDrainRequiresCompleteExactTerminalChain|TestCheckpointCollectFinalCleanupDrain|TestDrainFleetWithOrdinaryAndTransitionCleanedOwners' ./internal/hostruntime
go test -race -tags integration -count=2 -run '^Test(CheckpointAfterStoppedDiskRestarts|CheckpointColdOwnerLifecycle|CheckpointColdRecoveryAuthorityAndHolds|ColdRestartIncarnationsComputeAndHistoricalIsolation|WarmCleanupAtResumeLimit)$' ./internal/machines
```

All 32 Linux ARM64 executions passed without skips in a network-disabled container with Go 1.27.3. Linux ARM64 vet passed for both packages with the integration tag. The separate macOS ARM64 race run on `48ee27052` passed all ten PostgreSQL executions in 22.714 seconds before the verifier changes. Those tests cover admission and release of reservations with synthetic observations. The temporary server stopped and its directory was removed. Neither selection demonstrates an installed guest lifecycle, a real disk reclamation run or external durability. Installed mixed-history proof remains open.
