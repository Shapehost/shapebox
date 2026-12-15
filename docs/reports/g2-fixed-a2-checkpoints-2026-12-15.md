# G2 A2 checkpoint fixes, 15 December 2026

This source review covers the 12 mandatory checkpoint findings below at
`d11f934e6`. Each row links the implementation and the regression inspected.
No tests ran during this review. Existing installed evidence is scoped to
its recorded revision. The review leaves the [findings register](../security/findings-register.md)
unchanged and grants no human approval or release qualification.

## Retention and recovery

| Finding | Implementation reviewed | Regression and limits |
| --- | --- | --- |
| [CKP-30](../security/findings-register.md#ckp-30) | [CLI compaction](../../internal/userclient/exec_retention.go) writes the rejection watermark before removing eligible request records. [Helper retirement](../../internal/machines/exec_retirement.go) selects completed, eligible executions past the privacy window and tracks receipt and acknowledgement. | [TestExecRetentionKeepsLegacyAndUnknownAndFencesRollback](../../internal/userclient/exec_retention_test.go) and [TestExecRetirementBatchesReceiptAndAck](../../internal/machines/exec_retirement_integration_test.go) cover the separate stores. The [100-cycle disk run](release-n-lw8-disk-2026-12-13.md#request-retention) sampled a peak of 389 CLI requests and ended with 905 and 954 helper slots free. The limit remains. This evidence does not establish a continuous maximum or the network case. |
| [CKP-39](../security/findings-register.md#ckp-39) | The [retirement helper](../../internal/hostruntime/checkpoint_resume_retirement_linux.go) prepares [unlaunched retirement](../../internal/checkpoint/ownership_prepared_linux.go) against the expected ownership and manifest. Retry depends on the replacement ownership proof. | [TestClaimedResumeRetirementContractAndRetry](../../internal/hostruntime/checkpoint_resume_retirement_test.go) checks the retry binding. [TestClaimedResumeRetirementRetryAccounting](../../internal/machines/checkpoint_resume_retirement_integration_test.go) checks administrator admission, replay, old authority refusal and retained-copy charges. This covers the claimed path only. A launched runtime requires separate recovery evidence. |
| [CKP-40](../security/findings-register.md#ckp-40) | [ordinaryCleanupParentInventory](../../internal/hostruntime/ordinary_resume_cleanup_inventory.go) inventories whole parent families against allowed entries. | [TestOrdinaryCleanupProtectedRemoval](../../internal/hostruntime/ordinary_resume_cleanup_linux_test.go) verifies clean history, refuses an extra payload sibling in each of four families and verifies history again after fixture restoration. This checks history verification after cleanup. |
| [CKP-41](../security/findings-register.md#ckp-41) | [sweepOrphanTemps](../../internal/checkpoint/store.go) checks type, owner, permissions and link count under the store lock. A second link requires a recognized metadata record on the same inode. | [TestOrphanTemporarySweepRefusesForeignHardLinks](../../internal/checkpoint/fault_boundary_test.go) covers payload memory and foreign files. The same file's `TestOrphanTemporarySweepIsBoundedToStoreTemporaries` checks legitimate metadata links. Unattributed staging recovery remains separate under CKP-21. |

## Reboot fencing

The three SQL findings share [migration 0062](../../migrations/0062_reboot_fence_completeness.sql)
and [TestRebootFenceCompletenessUpgradeFencesHistoryTables](../../migrations/reboot_fence_completeness_integration_test.go).
The regression compares fenced and unfenced histories and checks the fence
error. The following entries identify distinct cases within that test.

| Finding | Implementation reviewed | Regression and limits |
| --- | --- | --- |
| [CKP-42](../security/findings-register.md#ckp-42) | `reboot_fence_lineage_machine` resolves a transition operation through its attempt or lifecycle. `reject_reboot_fenced_history_write` refuses an empty lineage or a null member. | The “execution grant without lineage” case names an existing operation outside both valid paths. |
| [CKP-43](../security/findings-register.md#ckp-43) | The trigger combines old and new lineage arrays on update and locks the distinct machines in ID order. It checks every machine against retirement. | The cases move a fenced tombstone and assignment to an unfenced lineage. Other cases mix fenced and unfenced references on a single assignment or resume attempt. |
| [CKP-44](../security/findings-register.md#ckp-44) | The history triggers include DELETE. The old row supplies lineage on deletion. Any exception for a fenced write must be explicitly true. | “fenced tombstone deleted” and “fenced assignment deleted” require refusal. Deleting the unfenced assignment is the control. |
| [CKP-45](../security/findings-register.md#ckp-45) | [Owner locks](../../internal/hostruntime/reboot_retirement_authority.go) apply the recovery fence. [Transition ownership observation](../../internal/machines/checkpoint_transition_observation.go) calls `rebootUnfenced`. [rebootRetirementBusy](../../internal/machines/reboot_retirement.go) checks unfinished retirement, disposal and ordinary recovery work. | [TestOwnerLocksApplyRebootRecoveryFence](../../internal/hostruntime/reboot_fence_coverage_test.go) and [TestEveryMachineGrantChecksRebootFence](../../internal/machines/reboot_fence_coverage_test.go) are source guards. [TestPersistentProfileLockAppliesRebootRecoveryFence](../../internal/hostruntime/persistent_profile_lock_fence_linux_test.go) covers the Linux lock. [TestRebootCollectionBusyCoversRetirementBusySet](../../internal/machines/reboot_collection_integration_test.go) compares the busy sets. |
| [CKP-46](../security/findings-register.md#ckp-46) | The [historical helper](../../internal/localhelper/historical_recovery.go) and [ordinary helper](../../internal/localhelper/server.go) both call [withRebootRecoveryFence](../../internal/localhelper/reboot_fence.go) before opening runtime state. | [TestRuntimeOpensBindRebootRecoveryFence](../../internal/localhelper/reboot_fence_test.go) checks the call sites. [TestRetainedRecoveryFleetRefusesRebootFencedRoot](../../internal/hostruntime/retained_recovery_fleet_linux_test.go) compares bound and unbound profiles. The fence depends on configuring a recovery registry. |

## Restore and storage release

| Finding | Implementation reviewed | Regression and limits |
| --- | --- | --- |
| [CKP-47](../security/findings-register.md#ckp-47) | [openRestoreGate](../../internal/hostruntime/network_pool_restore_linux.go) brings the outer link up after acknowledgement and before adding the guest route. | [TestRestoreRouteKernelOrdering](../../internal/hostruntime/network_pool_restore_kernel_test.go) requires explicit kernel opt-in. [TestRestoreNetworkRouteFailureClosesGateAndRetainsIntent](../../internal/hostruntime/network_pool_restore_test.go) covers rollback. This does not identify the sole cause of the historical network failure. |
| [CKP-48](../security/findings-register.md#ckp-48) | [Collection completion](../../internal/machines/reboot_collection.go) requires a persisted grant for the same operation and the [result's current generation](../../internal/hostruntime/reboot_collection.go) before releasing holds. | [TestRebootCollectionReleasesExactHoldsOnce](../../internal/machines/reboot_collection_integration_test.go) refuses a well-formed later-boot receipt without a matching grant. `TestRebootCollectionRepairGenerationsAndSecondBoot` covers the repair path. |
| [CKP-49](../security/findings-register.md#ckp-49) | [Collection preconditions](../../internal/machines/reboot_collection.go) refuse unreleased snapshot and publication restore references. | [TestRebootCollectionRefusesBusyChangedOrDriftedState](../../internal/machines/reboot_collection_integration_test.go), subtest `unreleased-restore-reference`, checks a held publication import against a released import. It separately refuses a snapshot-restored owner even with a released reference because its root reference is outside the owner graph. |

**CKP-49 coverage limit.** The current subtest reaches the publication
reference check. It cannot isolate the snapshot-reference predicate.
[TestRebootRegistrationRefusesStrayRestoreReference](../../internal/machines/reboot_restore_integration_test.go)
covers earlier refusal of stray references. If the supported owner graph
expands to allow snapshot-restored collection, add a direct held versus
released snapshot test before relying on that path.
