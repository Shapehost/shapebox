#!/usr/bin/env bash
# Run in the package's existing Linux job with its normal temporary directory.
set -euo pipefail
case "${1:-}" in
  nodeclient/cleanupwire)
    pattern='^TestCleanupTransport$'
    required=(TestCleanupTransport{,/cancel_body,/truncated,/grant,/progress,/report,/large_grant,/large_progress,/empty,/redirect,/see_other,/compressed,/wrong_type,/duplicate_type,/denied,/no_content,/unexpected_content})
    ;;
  devcompose)
    pattern='^TestInitializationCanceledWithRealOwnership$'
    required=(TestInitializationCanceledWithRealOwnership{,/database,/config})
    ;;
  cprecovery)
    pattern='^Test(RecoveryConnectionIdentity|RetentionNeverDeletesNewestVerified|PruneRefusesReplacementDuringDeletion|PruneIncompleteEntryWithMultipleFiles)$'
    newest=TestRetentionNeverDeletesNewestVerified
    required=(
      TestRecoveryConnectionIdentity{,/ambient_port,/socket_port,/socket_list,/empty_host,/connection_name}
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
  localhelper)
    pattern='^Test(CandidateLimitsRoute|CandidateLimitsProcess|PublicationImportUnixWriterMatchesFramedServer|HelperRuntimeTrustLoadedOnlyAtStart|HelperRuntimeTrustNotReloadedFromDisk)$'
    required=(TestCandidateLimitsRoute TestCandidateLimitsProcess{,/valid,/duplicate,/stale,/trailing,/stack}
              TestHelperRuntimeTrustLoadedOnlyAtStart TestHelperRuntimeTrustNotReloadedFromDisk
              TestPublicationImportUnixWriterMatchesFramedServer{,/legacy,/v2})
    ;;
  userclient)
    pattern='^Test(UpgradeConfirmationExchange|UpgradeConfirmationReview|UpgradeConfirmationReader|UpgradeReview|UpgradeOperatorEndpointExchange|UpgradeEndpointRefusal|UpgradeOperatorExchange|UpgradeOperatorCustody|ServeUpgradeOperator)$'
    required=(TestUpgradeConfirmationExchange TestUpgradeConfirmationExchange/{success,missing_pin,wrong_registration,reused_custody,reused_peer,canceled}
              TestUpgradeConfirmationReview TestUpgradeConfirmationReview/{valid,wrong_digest,listener_mode,custody_mode,listener_key,custody_key,missing_listener,missing_custody,missing_pair}
              TestUpgradeConfirmationReview/{v1_fields,wrong_direction,server_name,hostname,wildcard,multicast,zero_port,noncanonical_port,occupied}
              TestUpgradeConfirmationReader TestUpgradeConfirmationReader/{missing,empty,duplicate,peer,local,enrolled_peer,enrolled_local,expired,future,invalid,unbounded,canceled}
              TestUpgradeOperatorEndpointExchange TestUpgradeOperatorEndpointExchange/{forward,wrong_peer,wrong_client,rollback,refused,wrong_custody_client,lost_ack}
              TestUpgradeReview TestUpgradeReview/{valid,pin,origin,direction,version,missing_registration,extra,duplicate,trailing,bad_ca,extra_ca,bad_cert,bad_peer}
              TestUpgradeReview/{ca_as_leaf,wrong_key,key_mode,key_link,key_symlink,extra_key,unsafe_dir,dir_link,review_link,review_mode,large_review}
              TestUpgradeEndpointRefusal TestUpgradeEndpointRefusal/{observer_both,observer_installer,observer_custodian,observer_enrollment,forward_remote}
              TestUpgradeEndpointRefusal/{rollback_control,forward_control,nil_roots,empty_roots,bad_name,empty_address,empty_pin,bad_leaf,missing_key,wrong_key}
              TestUpgradeEndpointRefusal/{short_key,nil_key_pointer,short_key_pointer,server_eku,custody_roots,custody_pin,custody_key,same_peer,same_local,cross_peer}
              TestUpgradeEndpointRefusal/{cross_local,self_peer,custody_self,node_installer,node_operator,node_custodian,node_publisher,archive_missing,archive_closed,archive_unsafe}
              TestUpgradeEndpointRefusal/{archive_existing,archive_dangling,observe_missing,logged_out,expired_session,demoted,stale_csrf,wrong_user,origin,invalid_review}
              TestUpgradeEndpointRefusal/{ambiguous,missing_review,expired,future,canceled,forward_archive,forward_observer,forward_custodian,forward_enrolled,forward_future}
              TestUpgradeOperatorCustody TestUpgradeOperatorCustody/{retained,refused,lost_ack}
              TestUpgradeOperatorExchange TestUpgradeOperatorExchange/{forward,rollback,retention_failure,review_mismatch}
              TestServeUpgradeOperator TestServeUpgradeOperator/{forward,rollback,read,invalid,wrong_direction,changed_review,wrong_plan,missing_observer,missing_store,register,arm}
              TestServeUpgradeOperator/{poll_lost,wrong_id,missing_invocation,extra_invocation,wrong_invocation,confirm,retain,changed_process,demoted,canceled,reply})
    ;;
  upgradegrant)
    pattern='^Test(Publication|StartChannel|RollbackSelector|RollbackSelectorRetire|RollbackChannel|OperatorStream|ObservationReady|ObservationStream|ConfirmationStream|CustodyStream|EndpointIdentity|OperatorAttempt)$'
    required=(TestEndpointIdentity TestEndpointIdentity/{client,server,snapshot,client_as_server,server_as_client,invalid_role,missing_chain,bad_der,bad_intermediate,expired}
              TestEndpointIdentity/{future,expired_intermediate,no_key,wrong_key,short_key,nil_key,short_pointer,malformed_rsa,malformed_ecdsa,unavailable}
              TestObservationReady TestObservationReady/{success,wrong_sequence,wrong_challenge,invocation_reply,read_protocol,denied,canceled,expired,enrolled}
              TestConfirmationStream TestConfirmationStream/{success,wire,wrong_challenge,wrong_digest,short_reply,long_reply,malformed_nanos,future,early,zero_invocation}
              TestConfirmationStream/{wrong_reader,wrong_operator,installer_protocol,custody_protocol,observation_protocol,ready_protocol,enrolled_reader,enrolled_operator}
              TestConfirmationStream/{expired,future_intent,different_sequence,different_generation,different_plan,invalid_invocation,load_mismatch,load_future,load_error,load_canceled}
              TestObservationStream TestObservationStream/{wrong_challenge,wrong_digest,short_reply,success,wrong_reader,wrong_observer,installer_protocol,custody_protocol,enrolled_reader,enrolled_observer,expired,future}
              TestObservationStream/{different_sequence,different_generation,different_plan,invalid_invocation,sample_error,sample_canceled}
              TestCustodyStream TestCustodyStream/{separate_api,round_trip,operator_as_custody,custody_as_operator,wrong_pin,oversize,closed}
              TestOperatorStream TestOperatorStream/{enrolled_peer,enrolled_local,duplicate_claim,round_trip,limit,wrong_pin,alpn,tls12,no_client_certificate,unverified_client,shared_key,resumed,expired,zero_pin,no_deadline}
              TestOperatorStream/{canceled,empty,oversize,empty_header,oversize_header,truncated,read_cancel,write_cancel,parent_cancel,closed}
              TestOperatorAttempt TestOperatorAttempt/{forward,rollback,invalid,unbounded,expired,future,wrong_arm,early,supply_invocation,missing_invocation,invalid_invocation}
              TestOperatorAttempt/{lost_poll,lost_result,wrong_id,wrong_direction,pending,wrong_generation,wrong_restart,stale,future_reply,cancel,late_cancel,closed,pins_changed}
              TestRollbackSelectorRetire TestRollbackSelectorRetire/{swap_intent,helper_started,nil,zero,wrong_installer,failed,binding,journal,source,generation,intent_time,rollback_time}
              TestRollbackSelectorRetire/{future,expired,missing,replacement,hard_link,symlink,parent,sync_failure,recreated,moved}
              TestRollbackSelector TestRollbackSelector/{absent,round_trip,exclusive,invalid,future,expired,stale,partial,oversize,noncanonical}
              TestRollbackSelector/{unknown_field,duplicate,wrong_mode,wrong_owner,wrong_group,hard_link,symlink,fifo,parent_symlink,parent_writable}
              TestRollbackSelector/{parent_changed,parent_churn,replaced,change_time,removed,file_sync,directory_sync,replace_during_sync}
              TestRollbackChannel TestRollbackChannel/{round_trip,invalid,unbounded,expired,occupied,wrong_node,wrong_installer,wrong_pid,wrong_invocation}
              TestRollbackChannel/{cancel_accept,cancel_dial,cancel_release,wrong_generation,wrong_sequence,wrong_restart,early,future,lost_identity}
              TestRollbackChannel/{reflect,extra,noncanonical,oversize,wrong_challenge,missing_confirmation}
              TestStartChannel TestStartChannel/{wrong_conn,release_missing,release_duplicate,release_mismatch,release_pid,release_address,release_noncanonical,release_oversize,release_timeout,release_canceled,release_wrong_kind}
              TestStartChannel/{round_trip,occupied,wrong_node,wrong_root,wrong_pid,wrong_plan,invalid,canceled,unbounded,timeout,closed,duplicate,oversize,noncanonical,wrong_version,wrong_pending}
              TestPublication TestPublication/{round_trip,wrong_uid,wrong_gid,stream,datagram,canceled,unbounded,timeout,duplicate,oversize,noncanonical,invalid_file,closed})
    ;;
  fsidentity)
    pattern='^TestExclusiveFlockHeld$'
    required=(TestExclusiveFlockHeld{,/exclusive,/duplicate,/missing,/shared,/other_holder,/released,/closed,/wrong_inode})
    ;;
  guestfilestreambridge)
    pattern='^TestFileStreamBridgeMalformedUploadActualEngine$'
    required=(TestFileStreamBridgeMalformedUploadActualEngine{,/wrong_digest,/wrong_final_offset,/missing_final_frame})
    ;;
  guestfilestream)
    pattern='^TestRecoveryProcess(Interrupted|Refused)Put$'
    required=(TestRecoveryProcessInterruptedPut{,/before_publish,/before_receipt,/receipt_renamed} TestRecoveryProcessRefusedPut{,/before_refusal,/before_unlink,/before_release})
    ;;
  nodeclient)
    pattern='^Test(AuthorizedStopRequiresAssignmentBeforeSavingProof|CheckpointRuntimeObservationBinding|DecoderRuntime|DecoderSessionPinsAndOrdering|PublicationDecoderEvidenceContract|PublicationImportExportContention|PublicationObjectStoreOutageNeverMarksDurableAndResumes|PublicationWorker(RecoversLostManifestAndAcknowledgements|LostManifestReplyWithDamagedData)|(Rotation|CertificateRecovery)RequiresDurableIdentity|Snapshot(FailedCaptureAllowsIndependentProgress|DeletionIndependentProgress|RestartRotatesTwoFailedCaptures|RestartRecoversExactIntentOrSavedResult))$'
    pattern+='|^Test(SecurityFloorLateUpgrade|SecurityFloorPendingUpgradeDefersRaise|RollbackHeartbeatEcho|HeldRollbackHeartbeat|InstalledRestartHeartbeat|UpgradeTerminalHeartbeat|UpgradeHeartbeatEcho|UpgradeHeartbeatAcknowledgement|PublishUpgradeAck|OpenService|UpgradeStartChannel|FirstUpgradeHeartbeat|ReviewUpgradeIdentity)$'
    pattern+='|^TestPublicationDeferredHeadAllowsJournalProgress$'
    pattern+='|^TestPublication(WorkerStorageFullRedactionAndRetry|StorageFullHeartbeatBudget)$'
    pattern+='|^TestPublication(Collection.*|FullJournalRefusalKeepsCollectionError|RestorePinnedImportRecoveryAndStartGate|RestoreLostSealReportAndLookup|RestoreDelayedTerminal|RestoreTerminalAfterRelease|RestoreTerminalAcknowledgement)$'
    pattern+='|^TestRuntimeReport(StopBinding(Compatible)?|AppliedStopAfterRestart)$'
    pattern+='|^TestDamage(RecoveryDispatch|StartupRoom|StartupJournal|StartupDiscovery|StartupSubmission|StartupReceipt|StopJournal|StopReplay|StopReplayProofChangedDuringRequest|StopDelivery|StopDispatch|StopBinding)$'
    capture=TestSnapshotFailedCaptureAllowsIndependentProgress
    deletion=TestSnapshotDeletionIndependentProgress
    required=(
      TestPublicationDeferredHeadAllowsJournalProgress{,/success,/storage_full,/lookup_failure,/mixed_lookup_failure,/budget}
      TestPublicationWorkerStorageFullRedactionAndRetry{,/v1,/v2,/unavailable,/same_text}
      TestPublicationStorageFullHeartbeatBudget
      TestDecoderRuntime{,/success,/wrong_reply,/wrong_seal,/short_write,/missing_ack,/helper_error,/reconciliation_error}
      TestDecoderSessionPinsAndOrdering{,/raw,/range,/negative,/changed,/early,/repeat,/wrong_status,/wrong_digest,/wrong_length,/complete,/caller_mutation}
      TestPublicationDecoderEvidenceContract{,/portable,/portable_lost_seal,/worker,/worker_unix,/worker_unix_missing_index,/worker_unix_bad_reply,/worker_unix_bad_seal,/lost_seal}
      TestReviewUpgradeIdentity{,/single,/trust_set,/zero,/last_usable,/progress}
      TestReviewUpgradeIdentity/{negative,exhausted,overflow,pending,bad_progress,recovery_only,wrong_ca}
      TestReviewUpgradeIdentity/{ca_hash,node_id,leaf_node,server_url,server_ca,wrong_key,wrong_csr}
      TestReviewUpgradeIdentity/{duplicate,unknown,noncanonical,oversize,missing_sequence}
      TestUpgradeHeartbeatEcho TestUpgradeHeartbeatAcknowledgement
      TestUpgradeHeartbeatAcknowledgement/{acknowledged,ordinary,wrong_node,wrong_sequence,missing_probe,changed_probe}
      TestUpgradeHeartbeatAcknowledgement/{missing_pending,missing_generation,changed_generation,changed_plan,changed_authorization}
      TestUpgradeHeartbeatAcknowledgement/{unknown_member,wrong_case,alias,duplicate_sequence,other_node,other_state,other_sequence}
      TestUpgradeHeartbeatAcknowledgement/{preflight_changed,wrong_status,lost_reply,publish_failure}
      TestPublishUpgradeAck{,/publish,/replay,/temp,/canceled,/invalid,/wrong_owner,/state_mode,/missing}
      TestPublishUpgradeAck/{mode,hardlink,symlink,fifo,malformed,mismatch,replaced}
      TestRollbackHeartbeatEcho TestHeldRollbackHeartbeat TestHeldRollbackHeartbeat/{released,retired_after_confirmation,lost_before_confirmation,lost_channel,lost_selector,missing_release,no_deadline,long_deadline,wrong_node,wrong_sequence,wrong_certificate,wrong_expiry}
      TestHeldRollbackHeartbeat/{wrong_generation,failed_probe,changed_invocation,pending,ack,temp,lost_reply,wrong_echo,wrong_echo_generation}
      TestHeldRollbackHeartbeat/{pending_echo,wrong_reply_sequence,release_error,canceled,late_marker,late_identity}
      TestInstalledRestartHeartbeat TestInstalledRestartHeartbeat/{ordinary,non_service,no_invocation,zero_invocation,changed_invocation,late_marker,orphan,temp,failed_probe,lost_reply,terminal}
      TestOpenService TestOpenService/{ordinary,pending,completed,malformed,partial,duplicate,wrong_outcome,orphan,temp,existing_ack,missing_lock,missing_identity,wrong_node,missing_node,trust_change,revoked,marker_exchange,identity_exchange,state_exchange}
      TestSecurityFloorLateUpgrade TestSecurityFloorPendingUpgradeDefersRaise{,/writable,/hardlink,/completed,/incomplete,/authorization,/plan,/receipt,/duplicate,/alias,/unknown,/reordered}
      TestUpgradeTerminalHeartbeat TestUpgradeTerminalHeartbeat/{completed,non_service,late_marker,pending,malformed,duplicate,replaced,changed_receipt,missing,mode,hardlink,symlink}
      TestUpgradeTerminalHeartbeat/release_{absent,ack,deferred,failure,replaced,temp,wrong_ack,wrong_grant,wrong_plan}
      TestFirstUpgradeHeartbeat/{missing_wait,release_unchecked,release_closed,release_denied,release_canceled,release_ack,release_marker,release_identity,release_lock,release_revoked,release_revocation_file,release_rotation,release_temp}
      TestUpgradeStartChannel TestUpgradeStartChannel/{accepted,unbounded,canceled,missing_marker,existing_ack,dial_error,no_connection,wrong_node,wrong_pending,wrong_invocation,wrong_sequence,marker_exchange,identity_exchange,state_exchange,lost_lock,revoked,late_cancel,heartbeat_error}
      TestFirstUpgradeHeartbeat{,/accepted,/marker_exchange,/wrong_invocation,/wrong_state,/existing}
      TestFirstUpgradeHeartbeat/{lock_lost,lock_shared,lock_nonempty,revocation_file}
      TestFirstUpgradeHeartbeat/{lock_lost,revocation_file}_at_{file,directory}_sync
      TestFirstUpgradeHeartbeat/{revoked,rotated}_at_{file,directory}_sync
      TestFirstUpgradeHeartbeat/{exchange_before_send,send_error,sync_error_at_file_sync,sync_error_at_directory_sync,missing_sender}
      TestFirstUpgradeHeartbeat/{identity_before_post,identity_after_post}
      TestFirstUpgradeHeartbeat/{identity_changed,identity_missing,identity_replaced}_at_{file,directory}_sync
      TestDamageRecoveryDispatch{,/valid,/lost,/changed,/unmanaged,/stop,/late_stop,/held,/foreign}
      TestDamageStartupRoom
      TestDamageStartupJournal
      TestDamageStartupDiscovery
      TestDamageStartupSubmission
      TestDamageStartupReceipt
      TestDamageStopJournal
      TestDamageStopReplay
      TestDamageStopReplayProofChangedDuringRequest
      TestDamageStopDelivery
      TestDamageStopDispatch
      TestDamageStopBinding
      TestRuntimeReportStopBinding
      TestRuntimeReportStopBinding/{stop,drain,lookup}/{foreign_stop,different_timestamp,missing_shutdown}
      TestRuntimeReportStopBinding/{drain,lookup}/intent_only
      TestRuntimeReportStopBindingCompatible{,/running,/historical,/exact,/no_intent}
      TestRuntimeReportAppliedStopAfterRestart{,/stop,/lookup,/flush,/running_lookup,/exact,/prior_running,/unapplied}
      TestAuthorizedStopRequiresAssignmentBeforeSavingProof{,/network,/explicit_profile}
      TestCheckpointRuntimeObservationBinding{,/ordinary,/transition}
      TestPublicationCollectionAcknowledgement{,/exact,/publication,/operation,/project,/collector,/revoked}
      TestPublicationCollectionAcknowledgement/{revocation_operation,uncollected,zero_timestamp,missing_result,plan,different_accounting}
      TestPublicationCollectionWorkerReplaysLostAcknowledgement{,/before_commit,/after_commit}
      TestPublicationCollectionWorkerRejectsForeignBinding{,/node,/backend,/digest}
      TestPublicationCollectionWorkerSweepsCanceledUploadDebtAndReportsIdentity{,/lister,/no-lister}
      TestPublicationCollectionWorkBudget{,/work_deadline,/host_resumed_after_expiry}
      TestPublicationCollectionRemoverStopsAtWallClockDeadline
      TestPublicationCollectionPagedPlanExceedingOneResponseCompletes
      TestPublicationCollectionRefusesDiscontinuousPages{,/offset_gap,/target_changed,/attempt_changed,/protector_replaced,/protector_dropped,/progress_on_page,/page_reordered}
      TestPublicationCollectionResumesAcrossRunsFromRecordedProgress
      TestPublicationCollectionStopsWhenProgressRefused
      TestPublicationCollectionRunsWhenJournalIsFull
      TestPublicationCollectionRunsWhenFullJournalRefusesCancellation
      TestPublicationCollectionDuringByteBackoff{,/success,/backend_error}
      TestPublicationFullJournalRefusalKeepsCollectionError
      TestPublicationCollectionStopsFetchingAtFirstGap
      TestPublicationObjectStoreOutageNeverMarksDurableAndResumes{,/before_first_put,/mid_upload,/at_manifest}
      TestPublicationRestoreTerminalAfterRelease TestPublicationRestoreTerminalAcknowledgement
      TestPublicationRestoreDelayedTerminal{,/before_abort,/after_abort_error}
      TestPublicationRestoreLostSealReportAndLookup{,/v1,/v2}
      TestPublicationRestorePinnedImportRecoveryAndStartGate
      TestPublicationRestorePinnedImportRecoveryAndStartGate/{success,seal_reply,seal_foreign,begin_reply,wrong_manifest,backend_mismatch,bad_grant}{,_v2}
      TestPublicationImportExportContention{,/backoff,/cancellation}
      TestPublicationWorkerRecoversLostManifestAndAcknowledgements{,/damaged_gzip_v2}
      TestPublicationWorkerRecoversLostManifestAndAcknowledgements/{manifest,complete,lost_journal,release_reply,released}{,_v2}
      TestPublicationWorkerLostManifestReplyWithDamagedData{,/missing_data,/corrupt_data,/missing_data_v2,/corrupt_data_v2,/manifest_drift,/manifest_drift_v2}
      Test{Rotation,CertificateRecovery}RequiresDurableIdentity{,/file_sync_retry,/directory_sync_retry,/file_sync_reopen,/directory_sync_reopen}
      "$capture" "$deletion" TestSnapshotRestartRotatesTwoFailedCaptures
      TestSnapshotRestartRecoversExactIntentOrSavedResult{,/lost_completion,/lost_helper}
      "$capture"/{helper,late-lookup,late-authorize,old-peer,busy-source,bad-grant,bad-lookup,bad-redirect,bad-truncated-forbidden,bad-truncated-grant,late-unavailable,independent-hard-stop}
    )
    for pair in delete_then_capture capture_then_delete delete_then_delete; do
      required+=("$deletion/$pair"{,/helper,/late-lookup,/late-authorize,/old-peer,/busy-source,/bad-grant,/independent-hard-stop})
    done
    ;;
  checkpoint)
    pattern='^TestStoreCancellation(DuringCopyRemovesOwnedStaging|AtArtifactSync)$'
    required=(TestStoreCancellationDuringCopyRemovesOwnedStaging{,/data,/data_and_EOF,/data_and_failure}
              TestStoreCancellationAtArtifactSync{,/root.ext4,/state.bin})
    ;;
  hostruntime)
    pattern='^Test(AuthorizedStopLifecyclePublicationFailure|AuthorizedStopPersistsProofAndExactReplayWithoutNewShutdown|PersistentTerminalPublication|TeardownInventoryInstallerLock|LaunchArtifactCancelCopy|LaunchArtifactCancelAfterCreate|LaunchArtifactTimerCancellation|LaunchArtifactOwnershipBoundary|LaunchArtifactCancelAfterChown|LaunchArtifactCancelPartialCopy|LaunchArtifactCancelClone|LaunchStageArtifactLongestInterval|GenerationHelperDigest|GenerationHelperReadFailure)$'
    pattern+='|^TestCheckpointClockSampleOrder$'
    required=(TestCheckpointClockSampleOrder{,/same_time,/same_ack_observation,/observation_before_ack,/exact_budget,/over_budget}
              TestLaunchStageArtifactLongestInterval{,/earlier_slow_copy,/exact_tie_keeps_first,/compare_before_rounding}
              TestLaunchArtifactCancelAfterChown{,/executable,/disk}
              TestLaunchArtifactCancelCopy TestLaunchArtifactCancelAfterCreate
              TestLaunchArtifactCancelAfterCreate/{root.ext4,data.ext4,vmlinux}/{unchanged,replacement,nonempty,hardlink,symlink,missing}
              TestLaunchArtifactTimerCancellation{,/clone,/sync,/verify,/metadata_sync}
              TestLaunchArtifactOwnershipBoundary{,/before_root,/before_data,/after_executable,/after_disk}
              TestLaunchArtifactCancelClone{,/root_verify,/data_verify})
    required+=(TestAuthorizedStopLifecyclePublicationFailure{,/cleanup_failure,/occupied_intent,/occupied_terminal,/visible_intent,/visible_terminal,/displaced_intent,/displaced_terminal}
              TestAuthorizedStopPersistsProofAndExactReplayWithoutNewShutdown
              TestPersistentTerminalPublication{,/failed-start,/stop,/failed-inspect})
    pattern+='|^Test(LaunchArtifactCloneDirectorySync|StopVerificationFleetRoute|StopVerificationPublish)$'
    required+=(TestStopVerificationPublish{,/exact,/intent_readback,/terminal_readback}
              TestStopVerificationPublish/late_{intent,terminal}_{shutdown,launch,disk}
              TestStopVerificationPublish/{intent,terminal}_{create,write,fsync,dirfsync})
    required+=(TestLaunchArtifactCloneDirectorySync TestLaunchArtifactCloneDirectorySync/{root,data}/{cancel,eio}
              TestStopVerificationFleetRoute{,/exact,/unlock_before_challenge,/checkpoint_before_challenge})
    pattern+='|^TestSnapshotCaptureUsesQualificationLaneProfile$'
    required+=(TestSnapshotCaptureUsesQualificationLaneProfile{,/legacy,/qualification-lane})
    pattern+='|^TestOriginalShutdownTimeoutHandoff$'
    required+=(TestOriginalShutdownTimeoutHandoff{,/exact,/joined,/wrapped,/caller_deadline,/canceled,/success})
    required+=(TestTeardownInventoryInstallerLock TestGenerationHelperDigest TestGenerationHelperReadFailure TestLaunchArtifactCancelPartialCopy TestLaunchArtifactCancelPartialCopy/{firecracker,jailer,vmlinux,initrd}/{before_read,before_write})
    ;;
  *) exit 2 ;;
esac
if [[ $1 == hostruntime ]]; then
  pattern+="|^TestCandidateLimits$|^TestCheckpointContextReader(Cancellation|AfterBlockedRead)$"
  required+=(TestCandidateLimits TestCheckpointContextReaderCancellation
             TestCheckpointContextReaderAfterBlockedRead{,/data,/data_and_EOF,/EOF,/read_error,/data_and_read_error,/live_data_and_EOF})
fi
# Go selects the parent first, even when only a subtest pass is required.
for name in "${required[@]}"; do
  if ! [[ ${name%%/*} =~ $pattern ]]; then
    echo "$1 selector excludes required test $name" >&2
    exit 1
  fi
done
log=$(mktemp)
trap 'rm -f "$log"' EXIT
go test -count=1 -timeout 3m -v -run "$pattern" "./internal/$1" | tee "$log"
for name in "${required[@]}"; do
  awk -v name="$name" '$1 == "---" && $2 == "PASS:" && $3 == name && $4 ~ /^[(]/ { found=1 } END { exit !found }' "$log" || {
    echo "Missing pass for $name" >&2
    exit 1
  }
done
