# G2 A2 sampled fixes, 15 December 2026

Source review at `d11f934e6` of all 20 A2 rows marked `sampled fix` in
the candidate ledger. Paths below are relative to `internal/`. Test names
identify assertions in source. The original review was source-only. The SNP-21 follow-up below
records a local test run. No installed checks or independent approval are recorded here. The [register](../security/findings-register.md)
has the original scope of each finding.

## Recovery and lifecycle

| Finding | Implementation | Named regression and scope |
| --- | --- | --- |
| CKP-12 | `hostruntime/failure_cause.go` bounds typed diagnostics. `hostruntime/console_tail_linux.go` persists a bounded console tail. | `TestCheckpointResumeFailureCausePerStage`, `TestFailureCauseMessageRedactionAndBounds` and `TestConsoleTailSurvivesHelperDeath` cover cause classification, disclosure limits and persistence. |
| CKP-20 | `machines/checkpoint_resume_disposal.go` supports targeted disposal of a retired resume attempt's retained copy. | `TestRetainedRetiredCopyDisposalAfterWarmRetry` and `TestRetainedRetiredCopyDisposalWhileRetryRuns` distinguish settled and active retries. |
| CKP-22 | `nodeclient/host_stack.go` and `machines/host_stack.go` compare the observed and recorded host stacks before resume and in maintenance planning. | `TestHeartbeatReportsHostStack` and `TestHostStackGuardRefusesResumeAndShowsInMaintenancePlan` cover reporting and refusal. |
| CKP-52 | `hostruntime/checkpoint_cold_launch_files_linux.go` checks the jailed executable's mode and digest separately from installed binaries. | `TestColdContainedExecutableMetadataAndContent` checks both metadata and content. |
| CKP-59 | `hostruntime/checkpoint_cold_disposal_manager.go` republishes the exact completed target result on the source when disposal finds a completed runtime. | `TestCheckpointColdDisposalRepairsCompletedWinnerWithoutLaunching` checks recovery without disposal or relaunch. |
| CKP-62 | `machines/idle.go` refuses an idle lookup outside the requested project. | `TestIdlePreviewForeignProjectOwnerDeniedWithoutMutation` checks HTTP 403 and unchanged state. |
| CKP-64 | `serviceinstall/forwarding_runtime_linux.go` delegates checkpoint history verification to hostruntime. `hostruntime/checkpoint_drain.go` verifies collection intent and result pairs. | `TestCheckpointCollectFinalCleanupDrainRequiresCompletedCollectionPairs` checks final drain acceptance. |
| CKP-67 | Hostruntime receipt validators reuse checked commands and digests, for example in `ordinary_resume_cleanup.go`. | `TestOrdinaryResumeValidationCostIsLinearInNesting`, `TestTransitionValidationValidatesResumeCommandOnce` and `TestReceiptValidationValidatesEmbeddedCommandOnce` check nested work across the three families. |
| CKP-88 | `machines/checkpoint_recovery.go` checks current ownership when issuing a recovery challenge and recording the probe result. | `TestCheckpointRecoveryAuthorityHoldsAndCleanup` and `TestCheckpointRecoveryExpiredChallengeRefresh` cover the original report and refresh failures. |
| CKP-97 | `guestfilestream/warm_cleanup.go` checks distinct assignments and advancing machine generations while allowing successive assignments at epoch 1. | `TestWarmCleanupRejectsBrokenLineage` in executiongrant explicitly accepts the two epoch-1 assignments. |
| CKP-113 | `machines/desired.go` recognizes superseded transition cleanup. `nodeclient/lifecycle.go` settles a refused lookup when supersession is established. | `TestLifecycleRefusedLookupOfSupersededOpIsSettled` and `TestLifecycleRefusedLookupStillFailsUnlessSuperseded` check the node decision. |
| CKP-119 | `nodeteardown/workspace_linux.go` recognizes the expected qualification lane for a never-enrolled node without owners. | `TestPlanNeverEnrolledQualificationLane` and `TestApplyNeverEnrolledQualificationLaneChanged` cover planning and changes before apply. |
| CKP-121 | `hostruntime/persistent_shutdown.go` selects the checkpoint stop path only on the checkpoint ownership refusal. | `TestAuthorizedStopTakesCheckpointPathOnlyWhenCheckpointOwned` checks the distinction. |

## Reboot registration and storage collection

| Finding | Implementation | Named regression and scope |
| --- | --- | --- |
| CKP-19 | `httpapi/reboot_retirement.go` allows 16 MiB plus 64 KiB for administrator registration, separately from smaller requests. | `TestRebootRegistrationIngressAdmitsMaximalInventory` and `TestRebootRegistrationIngressBoundary` check valid inventory and the wire limit. |
| CKP-85 | The same file caps identifier requests through `decodeRebootCollection` at 16 KiB. | `TestRebootSmallIngressBoundaries` checks declared and unknown lengths at the limit and one byte over. |
| CKP-98 | `hostruntime/reboot_inventory_linux.go` accepts a completed authorized stop with matching shutdown records. | `TestRebootInventoryAuthorizedStopClosures` and `TestRebootInventoryRefusesNonTerminalOrDifferingShutdownRecords` cover acceptance and refusal. |
| CKP-118 | `machines/reboot_deleted_owner.go` and `machines/reboot_ownership.go` recognize a released, disposed suspend beside a completed deletion without requiring a successful suspend receipt. | `TestRebootDeletedOwnerWithDisposedSuspend` exercises this registration case. |

## Snapshot publication

| Finding | Implementation | Named regression and scope |
| --- | --- | --- |
| SNP-19 | `machines/publication_restore.go` rechecks potential capacity when node rows were skipped under lock and retries placement. | `TestPublicationRestoreNodeLockDoesNotFakeNoCapacity` checks temporary contention. |
| SNP-21 | The [beta policy](../operator/publications.md#beta-retention-policy) requires explicit deletion and separate review of local snapshots and remote publications. | `TestPublicationRetentionTombstoneGraceCollectionAndUploadFence` covers explicit deletion and grace. The follow-up below adds coverage for aged records. |
| SNP-22 | `snapshotpublication/sweep.go` processes chunk windows with a resumable cursor and checks listed manifests before deletion. | `TestSweepResumesAcrossRunsWithCursorAndPartialWindows` checks continuation. `TestSweepBeyondFormerManifestBoundHonorsEveryManifest` exceeds the old 2,048-manifest limit. The cursor test alone does not demonstrate a million-chunk run. |

## SNP-21 follow-up

On `fcb84e0c4` plus the new test, Go 1.27.3 and a disposable local PostgreSQL
16.16 cluster ran three integration tests in `internal/machines` with three
passes and no skips. `TestSnapshotRecoveryAgeAloneDoesNotExpireSnapshotOrPublication`
backdates inventory timestamps by ten years, preserving the capture receipt's
matching completion time. Neither node poll receives deletion or collection
work. Both entries retain their charges and restore eligibility in the recovery
view. This tests the control plane with synthetic timestamps. It does not
exercise a physical restore or long-running storage.

The companion tests were `TestSnapshotRecoveryReleasedPublicationRemainsChargedAfterLocalDelete`
and `TestPublicationRetentionTombstoneGraceCollectionAndUploadFence`.
