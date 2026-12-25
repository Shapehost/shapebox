#!/usr/bin/env bash
# Run in the package's existing Linux job with its normal temporary directory.
set -euo pipefail
case "${1:-}" in
  cprecovery)
    pattern='^Test(RetentionNeverDeletesNewestVerified|PruneRefusesReplacementDuringDeletion|PruneIncompleteEntryWithMultipleFiles)$'
    newest=TestRetentionNeverDeletesNewestVerified
    required=(
      "$newest"
      "$newest/alone_over_the_size_bound"
      "$newest/size_bound_removes_older_kept_entries_only"
      "$newest/newest_by_snapshot,_not_by_name"
      "$newest/this_run's_entry_survives_a_future-dated_record"
      "$newest/failed_run_deletes_no_verified_entry"
      "$newest/random_policies"
      TestPruneRefusesReplacementDuringDeletion{,/payload_after_record,/directory_before_rmdir}
      TestPruneIncompleteEntryWithMultipleFiles
    )
    ;;
  fsidentity)
    pattern='^TestExclusiveFlockHeld$'
    required=(TestExclusiveFlockHeld{,/exclusive,/duplicate,/missing,/shared,/other_holder,/released,/closed,/wrong_inode})
    ;;
  guestfilestream)
    pattern='^TestRecoveryProcessInterruptedPut$'
    required=(TestRecoveryProcessInterruptedPut{,/before_publish,/before_receipt,/receipt_renamed})
    ;;
  nodeclient)
    pattern='^Test(AuthorizedStopRequiresAssignmentBeforeSavingProof|CheckpointRuntimeObservationBinding|PublicationCollectionStopsFetchingAtFirstGap|PublicationWorker(RecoversLostManifestAndAcknowledgements|LostManifestReplyWithDamagedData)|(Rotation|CertificateRecovery)RequiresDurableIdentity|Snapshot(FailedCaptureAllowsIndependentProgress|DeletionIndependentProgress|RestartRotatesTwoFailedCaptures|RestartRecoversExactIntentOrSavedResult))$'
    capture=TestSnapshotFailedCaptureAllowsIndependentProgress
    deletion=TestSnapshotDeletionIndependentProgress
    required=(
      TestAuthorizedStopRequiresAssignmentBeforeSavingProof{,/network,/explicit_profile}
      TestCheckpointRuntimeObservationBinding{,/ordinary,/transition}
      TestPublicationCollectionStopsFetchingAtFirstGap
      TestPublicationWorkerRecoversLostManifestAndAcknowledgements{,/damaged_gzip_v2}
      TestPublicationWorkerRecoversLostManifestAndAcknowledgements/{manifest,complete,lost_journal,release_reply,released}{,_v2}
      TestPublicationWorkerLostManifestReplyWithDamagedData{,/missing_data,/corrupt_data,/missing_data_v2,/corrupt_data_v2}
      Test{Rotation,CertificateRecovery}RequiresDurableIdentity{,/file_sync_retry,/directory_sync_retry,/file_sync_reopen,/directory_sync_reopen}
      "$capture" "$deletion" TestSnapshotRestartRotatesTwoFailedCaptures
      TestSnapshotRestartRecoversExactIntentOrSavedResult{,/lost_completion,/lost_helper}
      "$capture"/{helper,late-lookup,late-authorize,old-peer,busy-source,bad-grant,bad-lookup,bad-redirect,bad-truncated-forbidden,bad-truncated-grant,late-unavailable,independent-hard-stop}
    )
    for pair in delete_then_capture capture_then_delete delete_then_delete; do
      required+=("$deletion/$pair"{,/helper,/late-lookup,/late-authorize,/old-peer,/busy-source,/bad-grant,/independent-hard-stop})
    done
    ;;
  hostruntime)
    pattern='^Test(AuthorizedStopLifecyclePublicationFailure|AuthorizedStopPersistsProofAndExactReplayWithoutNewShutdown|PersistentTerminalPublication|TeardownInventoryInstallerLock|LaunchArtifactCancelPartialCopy|LaunchArtifactCancelClone|LaunchStageArtifactLongestInterval|GenerationHelperDigest|GenerationHelperReadFailure)$'
    required=(TestLaunchStageArtifactLongestInterval{,/earlier_slow_copy,/exact_tie_keeps_first,/compare_before_rounding}
              TestLaunchArtifactCancelClone{,/root_verify,/data_verify})
    required+=(TestAuthorizedStopLifecyclePublicationFailure{,/cleanup_failure,/occupied_intent,/occupied_terminal,/visible_intent,/visible_terminal}
              TestAuthorizedStopPersistsProofAndExactReplayWithoutNewShutdown
              TestPersistentTerminalPublication{,/failed-start,/stop,/failed-inspect})
    required+=(TestTeardownInventoryInstallerLock TestGenerationHelperDigest TestGenerationHelperReadFailure TestLaunchArtifactCancelPartialCopy TestLaunchArtifactCancelPartialCopy/{firecracker,jailer,vmlinux,initrd}/{before_read,before_write})
    ;;
  *) exit 2 ;;
esac
log=$(mktemp)
trap 'rm -f "$log"' EXIT
go test -count=1 -timeout 3m -v -run "$pattern" "./internal/$1" | tee "$log"
for name in "${required[@]}"; do
  grep -Eq "^[[:space:]]*--- PASS: $name [(]" "$log" || {
    echo "Missing pass for $name" >&2
    exit 1
  }
done
