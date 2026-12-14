# Reboot inventory and loss rehearsal readiness · 13 December 2026

**L13 remains held.** This [S26 review](../plans/completion/delegation.md#s26)
covers source behavior and isolated fixtures. No boot transition, power loss,
storage collection or installed recovery was performed for this report.
The [LW13 procedure](../runbooks/release-n-reboot-replay.md) now records the
restart and inventory corrections below. Capacity, tool pins and destructive
authority remain unresolved.

## Evidence by record family

The [first Linux manifest](evidence/release-n-linux-fixtures-2026-12-13.csv)
contains 50 `TestReboot*` cases at `16cc93cd3`. The [run report](release-n-linux-fixtures-2026-12-13.md#capacity-and-reboot-inventory)
preserves the temporary filesystem failure and successful retry.
The [later manifest](evidence/linux-isolated-2026-12-13.csv) and
[run report](linux-isolated-2026-12-13.md) cover a separate build.
The cases below refer to the first manifest unless otherwise stated.

| Area | Evidence and limits |
|---|---|
| Ownership and reboot reconciliation | `TestRebootDeviceInventory`, `TestRebootDeviceRegistration` and `TestRebootFullFleetInventorySelectedMachineAndRoutes` exercise device and route binding. At `53fd1eaa0`, `TestRebootGraphRejectsMixedDeviceRecords`, `TestRebootNetworkRecordRequiresOwnerRoute` and `TestRebootRetirementBindsLossToOneBoot` passed. |
| Checkpoint deletion and integrity recovery | `TestRebootInventoryAcceptsCheckpointDeletedOwner`, `TestRebootInventoryAcceptsMultiCycleCheckpointDeletedOwner` and `TestRebootInventoryRefusesCheckpointDeletedOwnerShapes` exercise the [deleted owner closure](../reboot-inventory-reader.md#checkpoint-deleted-owner-ckp-102-cd1). `TestRebootInventoryAcceptsD1IntegrityAbort` covers an abort. `TestRebootInventoryRefusesColdRecoveryAndFenceUnderQ6` preserves the old-boot hold. |
| Restored and retired routes | `TestRebootInventoryRestoreNetworkRealRoot`, `TestRebootInventoryRestoreNetworkBinding` and `TestRebootInventoryRefusesUnsafeRetiredRoutes` cover inventory. The `6f88911a6` regression `TestRecoveryQualificationPoolRejectsTenantCollision` passed at `53fd1eaa0`. It distinguishes qualification operations from tenant owner and alias routes in all three retired-route states. The [restricted warm resume PostgreSQL fixtures](../plans/completion/execution.md) at `a93a4c6e9` are separate evidence. |
| Terminal state and retry | `TestRebootInventoryAcceptsOrdinaryTerminalRecovery`, `TestRebootInventoryRefusesLaunchedOrdinaryResumeWithoutTerminal`, `TestRebootInventoryAcceptsRetirementRefusalTombstone` and `TestRebootInventoryRefusesTamperedRetirementRefusal` distinguish settled history from ambiguity. `TestRebootRetirementCrashReplayAtJournalBoundaries` exercises journal replay on a running kernel. A refusal releases no copy budget. |

## Boot-by-boot acceptance matrix

These are expected observations for review. Each row needs timestamped,
candidate-bound evidence. Keep the same machine identity across the fault
and compare both generations, boot IDs and owner sets.

| Phase | Required evidence | Stop or hold |
|---|---|---|
| Boot A, before fault | Record the original generation, fleet root and profile, owner claims, route hashes, reservations and maintenance plan. Capture the writer's durable acknowledgment, completed exec result, in-flight file operation and final pre-fault journal inventory after fixtures exist. | Stop before any fault if a fixture or authorization changed, a renewal failed or an owner cannot be attributed. |
| Powered off | Independently record the single approved guest outage and its duration of at least five minutes. A co-located control plane cannot supply the during-outage plan. | Do not infer the absence of failover from an unreachable control plane. A full OPS-20 observation requires a separate target with a surviving control plane. |
| Boot B, first observation | Exactly one boot change, same machine identity, new generation, correct XFS, automatic service startup and fresh qualification before Ready. Compare durable journal hashes. F-RUN remains ambiguous or fenced. F-CKP remains stranded and charged. F-STOP keeps its disks. | Stop on a missing durable record, a changed decodable result, spontaneous launch, silent cold boot, lost hold or manual intervention. Preserve originals. |
| Boot B, replay | Expired start, exec and file grants return 403. Record the original exec result separately. Verify the acknowledged data prefix on the scratch clone. Preserve an unfinished file intent or tombstone and the corresponding control-plane outcome. | Expiry alone cannot demonstrate single execution or generation binding. Reject any second execution or resume of old RAM. Apply the F-STOP correction below. |
| Boot B, inventory and settlement | Account for every owner and every active or retired route. Preserve the request digest, graph or exact refusal, receipt identities and reservation deltas. Only an authorized retirement receipt may release its covered compute. Storage needs its own collection receipt. | Keep unverified, cross-owner, unsupported or busy history held. Read back an uncertain receipt under its original operation. Do not retry under a fresh request key. |
| Any later boot before settlement | Record the unexpected boot and pending operations. Preserve old proofs and reconcile under separate review. | Stop. The prior boot's pending authority cannot be used. Version 3 still returns [`reboot_registration_v3_unsupported`](../../internal/hostruntime/reboot_v3.go). No second fault is part of L13. |

## Reviewed corrections and remaining prerequisites

1. **R.5 row 7 now expects restart refusal.** The [generation check](../../internal/machines/restart_generation.go)
   allows the specific cgroup inode change while comparing every other field,
   including the boot ID. [The control-plane regression](../../internal/machines/node_upgrade_facts_integration_test.go)
   expects `ErrNoCapacity` on restart and snapshot across a boot change even
   after Ready. At `6bebcc293` the coordinator ran all three `TestUpgradeFact*`
   cases three times on PostgreSQL with race detection. All nine passed,
   including the unchanged, helper-change and boot-change controls. Verify
   retained disks and no new incarnation in the installed rehearsal.
2. **R.6 needs the complete owner set.** The [Linux reader](../../internal/hostruntime/reboot_inventory_linux.go)
   rejects an unclaimed route. R.6 now includes F-CKP alongside F-RUN,
   F-STOP and all other retained owners. Exclude F-CKP from retirement
   and collection. An unfinished file can independently block inventory
   with `unfinished_guest_file`. Record that refusal and stop. A successful
   collection rehearsal needs a separately reviewed eligible root. Follow
   the [collection limits](../checkpoint-reboot-retirement.md) on network
   owners and retire all eligible owners before collecting any.
3. **Refresh P-P1 and G-R5 against the actual candidate.** The current
   [qualification reader](../../internal/hostruntime/reboot_inventory_qualification_provenance_linux.go)
   accepts canonical provenance as root context. Torn and invalid records
   still refuse. The [release builder](../../scripts/lab/release_n_build.py)
   builds and hashes the inspection binary separately. Neither fact proves
   what a future installed binary contains. Require reviewed pins for that
   binary and G-R1 through G-R4, covering request composition, both journal
   inventories, exact recorded replay and clone-only disk observation.
4. **Resolve the fixture budget and authority.** R.1 names three machines
   but requires four charges. The [capacity calculation](release-n-capacity-2026-12-13.md)
   budgets 25,280 MiB for four minimal slots and one suspended checkpoint,
   before scratch and other holds. Four active guests plus qualification
   exceed the recorded four vCPUs. Resolve peak concurrency, the fourth
   charge and the [installation hold](release-n-profile-sequence-2026-12-13.md#post-l08d-marker-check)
   without disturbing historical archives. Require L12 disposition, an
   isolated target, a fresh preflight and explicitly scoped H-WIN and H-PWR.
   H-R13 is separate per machine. A Linux availability window grants no
   destructive authority. Never power-cycle the shared parent.

[CKP-05](../security/findings-register.md#ckp-05),
[CKP-06](../security/findings-register.md#ckp-06),
[CKP-07](../security/findings-register.md#ckp-07),
[CKP-28](../security/findings-register.md#ckp-28) and
[CKP-102](../security/findings-register.md#ckp-102) remain open.
[CKP-103](../security/findings-register.md#ckp-103) follows L05 for installed
retirement refusal evidence. No milestone decision follows from this review.
