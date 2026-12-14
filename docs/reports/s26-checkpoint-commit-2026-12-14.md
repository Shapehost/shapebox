# S26 · Checkpoint completion and missing commit acknowledgements

On 14 December 2026 twenty-one control-plane store methods returned a populated
terminal result alongside a database commit error. The rollback tests
reproduced this before each fix. A caller that checked only the returned
record could conclude that a reservation change had succeeded. This
finding concerns store return values. The test did not demonstrate an
HTTP success response to a failed transaction.

| Completion | Existing state checks retained in the test |
| --- | --- |
| [Managed deletion](../../internal/machines/checkpoint_integration_test.go) | Deleted machine, immutable receipt, unrelated machine reservation preserved |
| [Historical collection](../../internal/machines/checkpoint_collect_integration_test.go) | One older checkpoint released, successor still running and reserved |
| [Unlaunched resume retirement](../../internal/machines/checkpoint_resume_retirement_integration_test.go) | Original retirement replay, compute release and later retry accounting |
| [Ordinary resume cleanup](../../internal/machines/checkpoint_ordinary_cleanup_integration_test.go) | Full machine release and original retired checkpoint evidence |
| [Transition collection](../../internal/machines/checkpoint_transition_collect_integration_test.go) | Current operation and successor allocations preserved |
| [Transition cleanup](../../internal/machines/checkpoint_transition_cleanup_integration_test.go) | Machine and checkpoint holds released, desired deletion superseded |
| [Resume disposal](../../internal/machines/checkpoint_resume_disposal_integration_test.go) | Original and additional copy budgets released exactly once, source holds preserved |
| [Ordinary resume disposal](../../internal/machines/checkpoint_ordinary_resume_disposal_integration_test.go) | Only the failed copy released, predecessor unchanged |
| [Transition disposal](../../internal/machines/checkpoint_transition_disposal_integration_test.go) | Only target copy and compute released, six concurrent callers still record one completion |
| [Ambiguous transition disposal](../../internal/machines/checkpoint_transition_ambiguous_integration_test.go) | Drain required before releasing compute and the target copy |
| [Transition predecessor disposal](../../internal/machines/checkpoint_transition_predecessor_disposal_integration_test.go) | Old copy released with target and source allocations preserved |
| [Cold disposal](../../internal/machines/checkpoint_cold_disposal_integration_test.go) | Cold launch and disposal remain mutually exclusive, source holds survive until cleanup |
| [Suspend residue disposal](../../internal/machines/checkpoint_suspend_residue_disposal_integration_test.go) | Every hold retained until ordinary machine deletion |
| [Cold launch recovery](../../internal/machines/checkpoint_cold_launch_recovery_integration_test.go) | Target compute and disk released, conflicting launch refused |
| [Contained recovery](../../internal/machines/checkpoint_cold_contained_recovery_integration_test.go) | Target compute and disk released, source still requires cleanup |
| [Discovery cancellation](../../internal/machines/checkpoint_cancel_integration_test.go) | Only the unmaterialized checkpoint released, running machine unaffected |
| [Managed suspension](../../internal/machines/checkpoint_integration_test.go) | Compute released on verified exit, checkpoint disk held |
| [Prelaunch abort](../../internal/machines/checkpoint_prelaunch_integration_test.go) | Compute released, late resume refused |
| [Suspend abort](../../internal/machines/checkpoint_suspend_abort_integration_test.go) | Checkpoint released, machine still running and reserved |
| [Damage fence](../../internal/machines/checkpoint_damage_fence_integration_test.go) | Compute released while disks stay held, D4 opens a security incident and D2 does not |
| [Transition cancellation](../../internal/machines/checkpoint_transition_cancel_integration_test.go) | Original machine, reservation and checkpoint restored, target copy released, command no longer grantable |

The [driver wrapper](../../internal/machines/release_commit_integration_test.go)
finishes the actual transaction before returning the injected error.
Each [test sequence](../../internal/machines/checkpoint_release_commit_integration_test.go)
uses the same actor and request throughout. For discovery and transition
cancellation the test follows the canceled suspend or transition. Each
cancellation creates its own operation in the same transaction.

1. Force rollback. The operation has no terminal status or transition.
2. Commit and lose the acknowledgement. PostgreSQL shows the expected terminal status and
   exactly one transition for that operation.
3. Lose the acknowledgement on the replay transaction as well. The
   transition count stays at one.
4. Retry normally. The store returns the original result with replay
   set. All three injected errors yielded a zero result and replay unset.

## Local verification

All 22 injected cases reproduced a populated result on rollback before
the corresponding fix. The damage fence has separate cases for an
audited incident and a typed failure. After the fixes the following
race-enabled PostgreSQL checks passed.

- Six injected cases and five normal tests covered cleanup, collection
  and retirement at `d127afc5b`. The first three pairs also passed three
  times and in a clean archive of `350caaf0e`.
- Seven injected cases and eight normal tests covered disposal at
  `7020d7b31`. Cold and suspend residue disposal each ran three times.
- Eight injected cases, nine normal tests and one repeat of managed
  cleanup covered another seven methods. All 21 injected tests up to that point passed
  together under the race detector in a clean archive of `3da259c6f`,
  along with integration vet and the machines unit tests.
- The transition cancellation regression passed alongside the normal
  restoration, refusal and concurrent grant issuance cases. Integration
  vet passed again.

The fixture uses Go 1.27.3 on Darwin ARM64 and PostgreSQL 16.16 listening
only on a private Unix socket. Set `SHAPEBOX_TEST_DATABASE_URL` to a
disposable PostgreSQL database before running the integration cases.

```sh
go test -p 1 -race -v -count=1 -tags integration -timeout=5m -run '^Test(OrdinaryResumeCleanup(CommitFailure|ReleasesExactSourceChain)|TransitionCollection(PreservesSuccessorAllocations|CommitFailure)|TransitionCleanupCommitFailure|(ManagedCheckpointCleanupExactReceiptAndUnrelatedHold|CheckpointCollectAuthorityLineageAndAccounting|ClaimedResumeRetirementRetryAccounting)(CommitFailure)?)$' ./internal/machines
go test -p 1 -race -v -count=1 -tags integration -timeout=5m -run '^Test((OrdinaryResumeDisposal|ResumeDisposal|TransitionDisposal|TransitionAmbiguousDisposal|TransitionPredecessorDisposal)CommitFailure|ResumeDisposalProvenanceAndExactlyOnceAccounting|OrdinaryResumeDisposalReleasesOnlyFailedCopy|TransitionAmbiguousExactExpiredAuthorityRetainsHolds|TransitionDisposalReleasesOnlyVerifiedTargetCopy|TransitionPredecessorDisposal(PreservesTargetAllocation|BindsOldIssuedIntent))$' ./internal/machines
go test -p 1 -race -v -count=3 -tags integration -timeout=5m -run '^Test(CheckpointColdDisposal(CommitFailure|HoldsAndRaces)|CheckpointSuspendResidueDisposal(CommitFailure|EndToEnd))$' ./internal/machines
go test -p 1 -race -v -count=1 -tags integration -timeout=5m -run '^Test((CheckpointColdLaunchRecovery|CheckpointColdContainedRecovery|CheckpointDiscoveryCancellation|CheckpointPrelaunchAbort|CheckpointSuspendAbort|ManagedCheckpointSuspend|CheckpointDamageFenceIncident|CheckpointDamageFenceTyped)CommitFailure|CheckpointCold(Launch|Contained)RecoveryHoldsAndRaces|CheckpointDiscoveryCancellationAuthorityAndHolds|CheckpointPrelaunchAbortHoldsAndCleanup|CheckpointSuspendAbortEndToEnd|ManagedCheckpointSuspendResumeAuthorityAndHolds|CheckpointDamageFence(OperatorClassToPlatformAccount|TypedClassesAndD5Persistence|ReceiptBindingAndDrainingNode)|ManagedCheckpointCleanupExactReceiptAndUnrelatedHoldCommitFailure)$' ./internal/machines
go test -p 1 -race -v -count=1 -tags integration -timeout=5m -run '^TestTransitionCancel(CommitFailure|RestoresPreAdmissionState|Refusals|SerializesWithGrantIssuance)$' ./internal/machines
go vet -tags integration ./internal/machines
```

This verifies the store contract with a simulated node. Installed node
recovery, hardware failure, reboot and power-loss tests remain separate.
