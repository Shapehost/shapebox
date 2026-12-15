# G2 A2 recovery and collection review, 15 December 2026

At `d11f934e6`, all ten findings below have named regressions. This review
compares source with test assertions. It records no new test executions,
installed results or human approval.

## Checkpoint recovery and teardown

- [CKP-105](../security/findings-register.md#ckp-105) — In
  `internal/vmm/firecracker/client.go`, snapshot creation gets 60 seconds
  or the larger configured call timeout, subject to caller cancellation.
  `TestSnapshotCreateOutlivesPerCallTimeout` and
  `TestSnapshotCreateCancelAbortsExchange` in `client_test.go` exercise
  the client exchange. They do not measure installed snapshot latency.
- [CKP-107](../security/findings-register.md#ckp-107) — In
  `internal/hostruntime/checkpoint_network_journal.go`, transition resume
  validates the network request and proof in writer order.
  `TestCheckpointNetworkJournalTransitionResume` in
  `persistent_unspawned_linux_test.go` checks journal states. A restricted
  network boot requires separate evidence.
- [CKP-108](../security/findings-register.md#ckp-108) — In the same package,
  `persistent_unspawned_linux.go` and `persistent_linux.go` use a durable
  record to distinguish a refused launch from an ambiguous preparation.
  The guarded launch removes it immediately before starting the process.
  `TestTransitionUnspawnedLaunchSettlesThroughNeverLaunched`,
  `TestTransitionUnspawnedSettlementConvergesAfterEveryInterruption` and
  `TestTransitionPreparedWithoutUnspawnedRecordStillRefused` in
  `persistent_unspawned_linux_test.go` cover settlement, restart and refusal.
- [CKP-114](../security/findings-register.md#ckp-114) — In
  `internal/hostruntime/checkpoint_transition_drain.go`, typed pins select
  `ReadTransitionPublicationMetadata` with the transition owner's digest.
  `TestPublishedTransitionLifecycleDrain` in
  `checkpoint_transition_drain_published_linux_test.go` checks a published
  lineage with writer groups 61002 and 0.
- [CKP-115](../security/findings-register.md#ckp-115) — In
  `internal/hostruntime/persistent_shutdown_drain.go`,
  `VerifyCompletedShutdownHistory` routes transition deletion histories to
  `VerifyTransitionCleanedCheckpointHistory`. In the preceding test file,
  `TestTransitionCleanedShutdownHistory` checks the completed shutdown
  and rejects an incomplete or changed record pair. Both drain tests
  require a root-owned namespace.
- [CKP-120](../security/findings-register.md#ckp-120) — In
  `internal/nodeteardown/workspace_linux.go`, the planner can attribute
  retained records without an inventory request after drain and local
  layout checks. `TestPlanDrainVerifiedDrillTwoShape` in
  `drain_verified_linux_test.go` checks retention of the qualification lane
  and provenance after a completed owner deletion and refusal with a
  nonempty runs directory. This exercises planning only.

## Remote snapshot collection

- [SNP-01](../security/findings-register.md#snp-01) — In
  `internal/machines/publication_collection_scale.go`, pages carry attempt
  identity and the whole plan digest. `TestPublicationCollectionPagesFitTheNodeBound`
  checks the 64 KiB limit. In `internal/nodeclient`,
  `TestPublicationCollectionPagedPlanExceedingOneResponseCompletes` checks
  assembly and completion. Both suites use `publication_collection_scale_test.go`.
- [SNP-03](../security/findings-register.md#snp-03) — Migration 0064 and
  `ReportPublicationCollectionProgress` in the machines file above persist
  progress against a plan. `TestPublicationCollectionPagedHandOutAndDurableProgress`
  in `publication_collection_scale_integration_test.go` covers the PostgreSQL
  handout. `TestPublicationCollectionResumesAcrossRunsFromRecordedProgress`
  in the nodeclient scale suite checks continuation across runs.
- [SNP-38](../security/findings-register.md#snp-38) — In
  `internal/nodeclient/publication_collection.go`, `wallClockRemover.Delete`
  checks wall time before each deletion alongside the run's context budget.
  `TestPublicationCollectionRemoverStopsAtWallClockDeadline` in
  `publication_collection_test.go` advances a simulated clock two hours
  and verifies that the second delete never reaches the backend.
- [SNP-39](../security/findings-register.md#snp-39) — In
  `internal/snapshotpublication/sweep.go`, a listed protector must remain
  readable before collection can delete chunks. `TestSweepRetainsOnUncertainty`
  in `sweep_test.go` covers listed unpinned and foreign manifests that then
  read as absent. `TestSweepRequiresConsistentManifestPresence` in
  `sweep_consistency_test.go` checks target and protector discrepancies.
