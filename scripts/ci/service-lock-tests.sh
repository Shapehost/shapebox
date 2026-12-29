#!/usr/bin/env bash
# Run both complete packages. A root-only subtest can skip under a passing parent.
set -euo pipefail
bash scripts/ci/interruption-tests.sh upgradegrant
bash scripts/ci/interruption-tests.sh userclient
bash scripts/ci/interruption-tests.sh localhelper
results=$(mktemp)
trap 'rm -f "$results"' EXIT
go test -count=1 -timeout 45m -v ./internal/serviceinstall ./internal/nodeteardown 2>&1 | tee "$results"

# These startup regressions depend on Linux journal support.
go test -count=1 -timeout 3m -v -run '^Test(ControlledHeartbeat|RunRefusesStartWhenBucketVersioningRequiredAndUnmet|RunStopsOnVerifiedRevocationAndStaysStopped|RunRetriesTransientUnavailability)$' ./cmd/node-agent 2>&1 | tee -a "$results"

# Run the opt-in probes sequentially in the disposable unit container. The
# node needs to execute the test binary, but only root may read helper DATA.
(
  test "$(id -u):$(id -g)" = 0:0
  test "$(stat -f -c %T /tmp)" = tmpfs
  umask 077
  stage=$(mktemp -d /tmp/node-probe.XXXXXXXX)
  private=
  cli=
  cleanup_probe() {
    if [[ -n $cli ]]; then rm -f -- "$cli"; fi
    if [[ -n $private ]]; then rm -rf -- "$private"; fi
    rm -rf -- "$stage"
  }
  trap cleanup_probe EXIT
  private=$(mktemp -d /root/node-probe.XXXXXXXX)
  go build -o "$stage/shapebox" ./cmd/shapebox
  go test -c -o "$stage/serviceinstall.test" ./internal/serviceinstall
  chmod 0555 "$stage/shapebox" "$stage/serviceinstall.test"
  chmod 0711 "$stage"
  # Publish without replacing a preexisting file, directory or symlink.
  # The launcher checks the CLI has exactly one link.
  ln -T "$stage/shapebox" /tmp/shapebox
  cli=/tmp/shapebox
  rm -- "$stage/shapebox"
  # Start the supervision fixture in a clean process before the other
  # probes exercise helper and node credentials. Use the same executable,
  # mount and credentials, and require every case from each invocation.
  {
    for selector in '^TestInstalledParent$' '^TestInstalledPipeProbe$' '^Test(UpgradeLauncher|HelperNodeProbe|UpgradeGenerationNodeProbe|UpgradeNodeProcess|UpgradePublicationPeer|InstalledStageBegin)$'; do
      env -i HOME=/root TMPDIR="$private" SHAPEBOX_TEST_NODE_PROBE=1 \
        "$stage/serviceinstall.test" -test.v -test.timeout=90s -test.run="$selector" || exit 1
    done
  } 2>&1 | tee "$private/probes.log"
  if grep -F -- '--- SKIP:' "$private/probes.log"; then exit 1; fi
  cat "$private/probes.log" >> "$results"
)

verified=()
require_pass() {
  local name
  for name in "$@"; do
    if ! grep -Eq "^[[:space:]]*--- PASS: $name [(]" "$results"; then
      echo "Missing pass for $name" >&2
      exit 1
    fi
    verified+=("$name")
  done
}

require_pass TestRebootRecoveryInstallPreservesAndRechecksProtectedDirectories TestFreshRegistryChecksBracketActivation
require_pass TestUpgradeLauncher{,/live,/bad_digest,/extra_argument,/direct_child,/lost_channel,/other_binary,/wrong_boot,/short_deadline,/canceled,/malformed_order,/wrong_parent,/missing_stage,/aliased_stage,/stage_file}
require_pass TestInstalledPipeProbe{,/success,/wrong_reply}
require_pass TestInstalledParent{,/success,/blocked,/after_wait,/wrong_reply,/lease_downgrade,/lease_unlock}
grep -q 'confirmed child retirement allowed supervisor reuse$' "$results"
grep -q 'lost kernel lock blocked supervisor reuse through child reap$' "$results"
grep -q 'lease downgrade interrupted blocked child before retirement$' "$results"
require_pass TestInstalledChildStdio{,/ticket,/response,/no_deadline,/missing_eof,/blocked_output,/disconnected,/fifo,/identity,/unprovisioned,/suffix,/nil_child}
require_pass TestInventoryReviewSnapshot TestInventoryComparisonSnapshot TestInventoryApplyWindow{,/ordinary,/mixed,/paired}
require_pass TestInstalledParentTrust{,/mutate,/history,/ca,/node,/listener,/observation,/owner_refused,/before_reserve,/after_reserve,/failed_exec}
require_pass TestUpgradePlanProjectionElapsed{,/before_expiry,/at_expiry,/at_certificate_margin,/below_certificate_margin}
require_pass TestInstalledChildAdmission{,/refused,/shared_peer,/unrelated_enrollment,/history_drift,/channel_drift,/short_parent,/missing_pin,/replay}
require_pass TestInstalledChild{,/matching,/nil_child,/empty_ticket,/ticket_suffix,/other_ticket,/other_path,/other_node,/other_plan,/other_observation,/other_units,/other_installation,/other_cleanup,/short_deadline,/extended_deadline,/canceled,/missing_image,/missing_control,/missing_stage,/aliased_stage,/preloaded_image,/preloaded_control,/preloaded_stage,/legacy_operator,/retry}
require_pass TestInstalledResponse{,/valid,/plan,/authorization,/receipt,/outcome,/suffix,/wrong_source,/oversized}
require_pass TestInstalledLaunchScope TestInstalledObservationLifetime
require_pass TestUpgradeOwnerAttempt{,/retired,/process_exit,/unconfirmed,/missing,/partial,/symlink,/hardlink,/fifo,/mode,/owner,/other_pin,/other_scope,/invalid_trust,/already_started,/duplicate,/replaced,/changed,/lost,/sync_file,/sync_dir}
require_pass TestUpgradeOwnerLease{,/missing_pin,/wrong_file_pin,/wrong_root_pin,/cross_plan,/early_close,/unused,/missing,/mode,/owner,/nonempty,/symlink,/hardlink,/fifo,/directory_mode,/directory_replaced,/file_replaced,/lock_lost,/downgraded,/callback_change,/owner_loss,/owner_cancel,/loss_before,/owner_refused,/copy,/inheritance,/monitor_blocked_check}
test "$(grep -c 'verified service lease contention across exec and release after reap$' "$results")" -eq 4
require_pass TestUpgradeLaunchGrant{,/copies,/concurrent,/substitution,/refusal,/zero}
require_pass TestInstalledLifetime{,/one_shot,/lost_before,/lost_blocked,/callback_loss,/short_owner,/owner_cancel,/forward_expiry,/scope_mismatch,/missing_notification}
require_pass TestInstalledParentForwardReceipt{,/exact,/missing_wait,/future_completion,/extra_prior,/changed_time,/changed_install,/replaced_prefix,/unrelated_digest,/marker_agrees_with_wrong_digest,/missing_journal,/newer_attempt,/missing_receipt,/broken_stage_link,/missing_marker,/wrong_marker,/ack_reappeared,/owner_lost,/deadline,/changed_pin,/receipt_replaced,/marker_replaced}
require_pass TestInstalledStageBegin{,/success,/mismatched_digest,/marker,/replaced_root,/source_lost,/peer_lost,/late_marker}
require_pass TestUpgradeSupervisor{,/owner_loss,/owner_canceled,/owner_cancel_after_success,/owner_loss_at_cancel,/cleanup_limit,/late_cleanup,/image_drift,/thaw_image_drift,/rejected_attempt,/launcher_cancel,/live,/eof,/unexpected_data,/canceled,/wrong_plan,/wrong_boot,/expired,/non_parent,/unbounded,/extended_deadline,/short_margin,/thaw_eof,/thaw_data,/thaw_overrun}
require_pass TestUpgradeThawLimit{,/partial,/spent}
require_pass TestUpgradeFreezeWindow{,/cancel_during_inventory,/lost_ownership,/cancel_during_thaw}
require_pass TestUpgradeFleetWindow TestUpgradeFleetWindow/{forward_and_rollback,expired,pin_before,authority,pin_after}
require_pass TestUpgradeFleetWindow/{stop,cancel_after_stop,claim,authority_after_claim,pin_before_release}
require_pass TestUpgradeFleetWindow/{release,cancel_after_release,authority_after_release,start,authority_after_start,pin_after_start}
require_pass TestUpgradeHelperProcess TestUpgradeNodeProcess TestUpgradePublicationPeer
require_pass TestUpgradeGenerationNodeProbe/{generation,stopped_stack,candidate_limits} TestUpgradeCandidateLimits TestUpgradeEnvelopeSupport TestUpgradeStoppedStackProbeOutput
require_pass TestHelperNodeProbe TestUpgradeGenerationNodeProbe TestUpgradeGenerationProbeOutput
require_pass TestUpgradeCurrentResponder TestUpgradePlanCurrentSourceHistoryOrder
require_pass TestUpgradeCurrentResponder/{issuer_witness,issuer_execution,issuer_length,unused_witness,unused_issuer,unused_execution,oversized_key,excess_entries}
require_pass TestUpgradeCurrentResponder/{node,nonce,pin,missing,oversized,signature,snapshot,installation,unverified,proof,signer,canceled,drift,second_scan}
require_pass TestTeardownDecision{,/completed,/cancelled,/loss,/duplicate_use,/duplicate_workload,/escaped_duplicate,/case_alias,/optional_null,/extra,/case_only,/duplicate_ticket,/version,/kind,/reference,/workload,/mixed,/missing_cancellation} TestApplyDecisionInterlock/invalid_direct_decision
require_pass TestRetainedDecisionMatches TestRetainedDecisionsByInstallation
require_pass TestRetainedDecisionMatches/{accepted_loss,duplicate,whitespace,never_enrolled,different_digest}
require_pass TestRetainedDecisionsByInstallation/{missing,exchanged,reused,extra,exchanged_installations,reused_installation}
require_pass TestRetainedDecisionsByInstallation/original_{node,plan,file,intent,completion}
require_pass TestRetainedJournalWitness/{missing_original,different_plan,different_DATA,different_completion,different_node,oversize_plan,oversize_decision,mutated_originals}
require_pass TestRetainedJournalWitness/{missing_disclosure,refused_disclosure,canceled_disclosure,disclosure_lock_lost,disclosure_owner_replacement}
require_pass TestRetainedJournalWitness/{stable,different_decision,longer_history,first_journal_replacement,first_owner_replacement,journal_replacement,owner_replacement}
require_pass TestRetainedWitnessOriginalVerify/original_{next_decision,decision_reference,decision_whitespace,missing_decision}
require_pass TestRetainedPairLocked
require_pass TestRetainedPairLocked/cancel_{before_second_disclosure,final_lock}
require_pass TestRetainedPairLocked/during_first_{next_receipt,first_owner}
require_pass TestRetainedPairLocked/{short_prefix,wrong_receipt,swapped_pins,missing_target,second_receipt_replaced}
require_pass TestRetainedPairLocked/original_{missing,plan,decision,data,current_decision}
require_pass TestRetainedPairLocked/{originals,swapped_records,second_refused,missing_proof,first_refused}
require_pass TestRetainedWitnessOriginalVerify
require_pass TestRetainedWitnessOriginalVerify/{missing_disclosure,refused_disclosure,replacement_during_disclosure,cancelled_during_disclosure}
require_pass TestMixedApplySelection TestMixedApplySelection/{both_assignments,both_journals,all,ordinary_plan,check_only,caller_inventory}
require_pass TestMixedAssignmentEvidence TestMixedAssignmentEvidence/{ordinary,ambiguous,missing_checkpoint,changed_assignment,changed_successor,same_admin,changed_receipt,bad_signature,changed_body,changed_request,changed_graph,changed_blocker}
require_pass TestRetainedWitnessOriginalVerify/chain_{original,successor,mixed,longer}
require_pass TestRetainedWitnessOriginalVerify/replacement_at_first_signature
require_pass TestRetainedWitnessOriginalVerify/original_{node,intent,completion,DATA,plan,file,other_plan_bytes}
require_pass TestRetainedWitnessOriginalVerify/{journal_changed_during_original_verification,failed_original,before_reuse,after_reuse}
require_pass TestRetainedWitnessOriginalVerify/{busy_DATA,cancelled,extra_journal,plan_drift,receipt_drift,wrong_target,protected_inode,replacement_at_second_signature}
require_pass TestRetainedWitnessOriginalVerify/{missing_proof,unsigned_original,failed_recheck,second_installation}

require_pass TestUpgradeJournalProcessDeath TestUpgradeJournalProcessDeath/{plan,intent,staged,admission_closed,helper_quiescent,helper_stopped,swap_intent,swapped,helper_started,helper_verified,admission_reopen_intent,node_started,node_verified,completed,receipt,rollback_swap,rollback_swapped,rollback_helper,rollback_verified,swap_restored,swap_failed,helper_restored,helper_failed}/{before,written,file_sync,dir_sync}
require_pass TestUpgradeBackupProcessDeath TestUpgradeBackupProcessDeath/{managed,unmanaged}
require_pass TestUpgradeBackupProcessDeath/{managed,unmanaged}/{helper,node,preflight}_{written,file_sync}
require_pass TestUpgradeBackupProcessDeath/managed/forwarding_{written,file_sync}
require_pass TestUpgradeBackupProcessDeath/{managed,unmanaged}/dir_sync
require_pass TestUpgradeSwapProcessDeath TestUpgradeSwapProcessDeath/{swap,restore}
require_pass TestUpgradeSwapProcessDeath/{swap,restore}/{helper,node,forwarding,preflight}_{written,file_sync,renamed}
require_pass TestUpgradeSwapProcessDeath/{swap,restore}/{units_sync,config_sync}
require_pass TestUpgradeSwapProcessDeath/unmanaged TestUpgradeSwapProcessDeath/unmanaged/{swap,restore}
require_pass TestUpgradeSwapProcessDeath/unmanaged/{swap,restore}/{helper,node,preflight}_{written,file_sync,renamed}
require_pass TestUpgradeSwapProcessDeath/unmanaged/{swap,restore}/{units_sync,config_sync}
require_pass TestUpgradeTerminalProcessDeath TestUpgradeTerminalProcessDeath/{receipt_sync,written,file_sync,stage_sync,exchanged,exchange_state_sync,exchange_stage_sync,retired,retire_state_sync,retire_stage_sync,cleaned,cleanup_sync}
require_pass TestUpgradeJournalProcessDeath/pending/{written,file_sync,stage_sync,renamed,state_sync,final_sync}
require_pass TestUpgradeInterruptedPhaseTransitions TestUpgradeInterruptionRequiresExactIssuance TestUpgradeRollbackPhaseTransitions
require_transition() {
  grep -Eq "upgrade_interruption_phases_linux_test[.]go:[0-9]+: verified interrupted upgrade: $1$" "$results" || {
    echo "Missing interrupted upgrade check for $1" >&2
    exit 1
  }
}
for phase in 'plan only' pending 'torn receipt' 'unwitnessed receipt'; do
  require_transition "$phase"
done
for stage in intent staged admission_closed helper_quiescent helper_stopped swap_intent swapped \
  helper_started helper_verified admission_reopen_intent node_started node_verified completed; do
  require_transition "torn $stage"
  require_transition "$stage"
  require_pass "TestUpgradeInterruptionRequiresExactIssuance/$stage" \
    "TestUpgradeRollbackPhaseTransitions/$stage" "TestUpgradeRollbackPhaseTransitions/retained/$stage"
done

require_pass TestUpgradeInterruptedIntentMargin TestUpgradeReviewClock
require_pass TestUpgradePlanJournalWitnessWindow TestUpgradePlanJournalWitnessWindow/clock_pending
require_pass TestUpgradePlanJournalInitialClock TestUpgradePlanJournalInitialClock/{pins,unlock,rollback}
require_pass TestUpgradePlanJournalElapsed
require_pass TestUpgradePlanJournalElapsed/{,witness_}{before_grant_expiry,at_grant_expiry,at_certificate_margin,below_certificate_margin}
require_pass TestUpgradeIssuerNext/frozen_{stable,grant,certificate,historical}
require_pass TestUpgradeReviewClock/{before_grant,at_grant,at_certificate_margin,below_certificate_margin,middle_jump_then_stall,middle_jump_before_expiry}
require_pass TestUpgradeListener TestUpgradeListener/{nil_listener,unbounded,canceled,missing_identity,bad_certificate,missing_key,wrong_key,no_roots,empty_roots}
require_pass TestUpgradeListener/{no_peer,self,wildcard,no_directory,unsafe_directory,bad_node,bad_plan,deadline,cancel_accept,cancel_handshake}
require_pass TestInstallerOperatorMode TestInstallerOperatorMode/{legacy,modern,empty,missing_observation,missing_socket,legacy_observation,legacy_socket,modern_operator,legacy_stages,legacy_consumed,legacy_unavailable}
require_pass TestInstallerObservationPins/{trust_digest,bad_text,partial_legacy,oversize_legacy}
require_pass TestUpgradeStageExec/wrong_trust
require_pass TestRestoredFleetStageDigest/observation TestInstallerObservationPins
require_pass TestInstallerObservationPins/{equal,row_limit,stages,node,bad_node,issuer_fetch,catalog_fetch,observer_issuer_fetch}
require_pass TestInstallerObservationPins/{observer_catalog_fetch,report,observer_report,issuer,catalog,shared_key,short_issuer,short_catalog}
require_pass TestInstallerObservationPins/{plan,receipt,trust,config,preflight,version,manifest,prior_count}
require_pass TestInstallerObservationPins/{prior_digest,empty_rows,excess_rows,row_count,row_order,row_value,legacy_manifest,legacy_agent}
require_pass TestInstallerObservationPins/{modern_manifest,modern_agent,modern_missing,modern_extra,legacy_overlap,release_manifest,release_key,release_missing}
require_pass TestInstallerObservationPins/{release_extra,short_release_key}
require_pass TestInstalledOperator TestInstalledOperator/{forward,rollback,no_peer,no_listener,closed_listener,no_observer,no_reader,mismatch,no_operator_pin,no_retention,expired,canceled}
require_pass TestOperatorRetention TestOperatorRetention/{durable,uncertain,missing,wrong,changed,cancel,no_publish,no_reader}
require_pass TestOperatorConfirmationStore TestOperatorConfirmationStore/{reopen,duplicate,node,plan,invalid,offset,future,expired,cancel,unsafe_directory}
require_pass TestOperatorConfirmationStore/{file_sync,directory_sync,late_cancel,exchange,digest,other_node,other_plan,hard_link,symlink,unsafe_file}
require_pass TestOperatorConfirmationStore/{read_sync,read_cancel,read_exchange,truncated,trailing,duplicate_field,version,oversize,historical}
require_pass TestRestoredIdentity TestRestoredIdentity/{before,posted,missing,pre_replaced,early_post,no_post,in_place,old_link,wrong_sequence,skipped,wrong_expiry,certificate}
require_pass TestRestoredIdentity/{node,plan,authorization,ca,server,pending,ack,temp,revoked,wrong_dir,unlocked,closed_original,canceled}
require_pass TestRunningStageDigest{,/boot,/cgroup_device,/cgroup_inode,/node_inode,/supervisor_inode}
require_pass TestRunningStageDigest/{node,helper,forwarding}/{load,active,sub,fragment,dropins,pid,file,control,changed,invocation,started}
require_pass TestRunningStageDigest/{node_process,helper_process}/{pid,start,digest,device,inode,size,seconds,nanoseconds}
require_pass TestRestoredFleetStageDigest/{units,missing_units}
require_pass TestCaptureRestoredFleetSource{,/node_drift,/node_missing,/node_clock,/forwarding_clock,/success,/wrong_generation,/drift,/first_owner,/second_owner,/stale_clock,/canceled}
require_pass TestRestoredFleetSource{,/reused_pid,/installation,/plan,/generation,/boot,/capacity,/executable,/digest,/unpinned,/invocation,/invalid_invocation}
require_pass TestRestoredFleetSource/{zero_capture,capture_at_start,capture_after_start,equal_ticks,older_restart}
require_pass TestObservationListenerPreflight TestObservationListenerPreflight/{valid,nil_socket,closed,wrong_key,missing_peer,no_node,node_server,node_client}
require_pass TestObservationListenerPreflight/{canceled,close_during_ready,cancel_during_ready,refused,mutate_roots,mutate_identity}
require_pass TestRestoredObservationListener/{missing_owner,lost_before_ready,lost_during_ready,lost_before_first,lost_before_second,lost_before_third,lost_during_first,lost_during_second,lost_during_third}
require_pass TestRestoredObservationListener TestRestoredObservationListener/{success,ready_refused,wrong_ready_registration,second_process_drift,third_generation_drift,marker_during_first_read,wrong_registration,canceled}
require_pass TestUpgradeStageObserver/{wait_release,wait_failure,wait_canceled,wait_reentrant,wait_scope}
require_pass TestObservedRollbackFiles TestObservedRollbackFiles/{restored,target,backup,restored_unit,original_unit,wrong_digest}
require_pass TestObservationForms TestObservationForms/{stable,forwarding,nil_data,bad_plan,missing_parent,missing_backup,parent_mode,backup_mode,parent_link,backup_link,wrong_root,closed_data}
require_pass TestUpgradeActivationHandoff TestUpgradeActivationHandoff/{target,restored}/{stable,job,missing,invocation,changed,started,process,cancel,stamp}
require_pass TestObservationReleases TestObservationReleases/{stable,metadata,nil_journal,empty,short_tail,wrong_tail,missing_staged,wrong_plan,missing_old,missing_target,bad_old,bad_target,canceled}
require_pass TestObservedFilePins TestObservedFilePins/{restored,mixed_swap,wrong_original,changed_live,backup_replaced,backup_directory,missing_target,missing_installed,installed_replaced,target_replaced,backup_after_swap,not_restored,restored_replaced,late_replacement,late_backup_directory,late_target}
require_pass TestStageSourceReady TestStageSourceReady/{live,wrong_plan,wrong_install,wrong_generation,wrong_boot,wrong_digest,closed,failed,terminal,canceled,missing_clock,missing_channel}
require_pass TestObserverCaptureOnce TestObserverCaptureOnce/{success,failure,cancel,reentrant}
require_pass TestObserverSourceReady TestObserverSourceReady/{stable,lost_before,ready_error,cancel_ready,lost_ready,wait_error,cancel_wait,lost_wait}
require_pass TestRestoredCapture TestRestoredCapture/{swap,helper,identity,certificate,ca,missing_target,forms,time,old_inode,drift,marker,guard,stack,invocation,missing_journal,replaced_journal}
require_pass TestRestoredCapture/{equal_dispatch,earlier_dispatch,prior_invocation}
require_pass TestUpgradeStageObserver/mirror_{valid,future,intent,boundary,lost_peer}
require_pass TestUpgradeStageObserver/forward_{valid,missing,unlinked,replaced,extra,identity,guard,late_replacement}
require_pass TestRestoredFleetStageDigest TestRestoredFleetStageDigest/{capture_time,installation,plan,generation,boot,uid,gid,vcpus,memory,disk,zero_capacity,pid,start,digest,device,inode,size,ctime_sec,ctime_nsec,invocation,bad_installation,bad_plan,bad_generation,bad_boot,bad_pid,bad_start,bad_digest,bad_inode,bad_size,oversize,bad_invocation,zero_invocation,zero_capture}
require_pass TestStagePacketIO TestStagePacketIO/{pair,roundtrip,maximum,reply_close,empty_send,oversize_send,empty_receive,oversize_receive,wrong_pid,invalid_pid,rights,many_rights,passcred,stream,closed,nil_socket,peer_closed,unbounded,nil_context,expired,canceled,cancel_wait,deadline,backpressure}
require_pass TestUpgradeStageRequestRefusal TestUpgradeStageRequestRefusal/{empty,oversize,whitespace,duplicate,unknown,version,plan,boot,attempt,bad_plan,bad_boot,zero_attempt,upper_attempt,short_attempt,missing_attempt,sequence_zero,sequence_high,replay,early_plan,late_begin,verified,operation,missing_from,extra_from,expired,over_limit,zone,fraction,value}
require_pass TestUpgradeStageResponseRefusal TestUpgradeStageResponseRefusal/{empty,oversize,whitespace,version,plan,boot,attempt,sequence,operation,from,until,missing,zero_time,zone,fraction,instant_ok,begin,forward,release,zero,signed,leading_zero,overflow,boundary_ok}
require_pass TestStageRetirement TestStageRetirement/{forward,not_waiting,failed,canceled,lost_reply}
require_pass TestSupervisorPoll TestSupervisorPoll/{immediate,last_retry,readable,persistent,other_error}
require_pass TestStageDescriptors TestStageDescriptors/{cloexec,same_file,duplicate_socket,reopened_image,closed,nil}
require_pass TestUpgradeStageExec/{observer_unbound,observer_dead_guard,observer_missing_roots}
require_pass TestInstalledObservationPreflight TestInstalledObservationPreflight/{canceled,unbounded,self,injected,no_state,image_alias}
require_pass TestStageProposal TestStageProposal/{valid,wrong_plan,wrong_node,expired,envelope,interrupted,version,receipt,noncanonical}
require_pass TestUpgradeStageExec TestUpgradeStageExec/{success,probe,probe_to_installer,installer_to_probe,wrong_plan,wrong_image,wrong_source,refused_boundary,wrong_reply}
require_pass TestUpgradeStagePacket TestUpgradeStagePacket/{begin,plan,intent,staged,admission_closed,helper_quiescent,helper_stopped,swap_intent,swapped,helper_started,rollback_intent,boundary,release,forward}
require_pass TestUpgradeStageClock TestUpgradeStageClock/{fresh,confirmed,changed,stale,future,zero,zone,error,lost,canceled,missing}
require_pass TestUpgradeStageObserver TestUpgradeStageObserver/{swap,helper,retry_swap,retry_helper,wrong_review,omitted_consumption,skipped,duplicate,early_rollback,adjacent,unlinked,extra,plan_replaced,stage_replaced,install_replaced,receipt_replaced,late_replacement,identity_replaced,marker,guard,canceled,backwards,reentrant,after_rollback}
require_pass TestUpgradeStageObserver/{boundary_early,boundary_zero,boundary_error,boundary_guard,boundary_identity,boundary_journal,boundary_marker,boundary_canceled,boundary_reentrant,boundary_replay,release_early,release_wrong,release_error,release_guard,release_identity,release_journal,release_marker,release_canceled,release_reentrant,release_replay,release_regression,release_expired,release_last_tick}
require_pass TestRestoredPrefix TestRestoredPrefix/{initial,retry,repair_key,repair_row,receipt_drift,late_pending,missing_issuance,omitted_consumption,adjacent,unlinked,wrong_source,wrong_review,lost_guard,cancel}
require_pass TestModernRestartDispatch/{guard_listen,guard_publish,guard_pre,guard_start,guard_accept,guard_post,guard_load}
require_pass TestModernRestartObserver/{missing_guard,guard_capture,guard_start,guard_operator,guard_before_retain,guard_retain}
require_pass TestRestoredObservationListener/{guard_ready,guard_first,guard_second,guard_third}
require_pass TestModernRestartObserver/{missing_data,missing_agent,wrong_root,dangling_marker,ack}
require_pass TestModernRestartDispatch/{observer_marker_before,observer_marker_after,observer_ack_tmp,observer_revoked,observer_replaced_state,observer_identity_rename}
require_pass TestModernRestartObserver TestModernRestartObserver/{swap,helper,source,missing_operator,registration,rollback_intent,attempt,clock,operator_error,wrong_sequence,wrong_invocation,future}
require_pass TestModernRestartObserver/{process,helper_drift,generation,journal,expired,writer_receipt,writer_operator,writer_window,writer_process,retain,late_cancel,late_clock}
require_pass TestModernRestartDispatch TestModernRestartDispatch/{swap,helper,prepare,observer_registration,listen,publish,selector,stopped,unlock,start,accept,peer_pid,identity}
require_pass TestModernRestartDispatch/{observer_process_before,observer_invocation_before,observer_generation_before,observer_process_after,observer_generation_after}
require_pass TestModernRestartDispatch/{missing_continuity,registration_drift,selector_drift,selector_during_check,late_cgroup,late_helper,late_lock,continuity_cancel}
require_pass TestModernRestartDispatch/{archive_ack,archive_pin,same_tick,early_invocation,late_invocation,dispatch_clock_error,dispatch_regression,behind_witness,dispatch_expired,return_clock_error,return_regression,return_expired}
require_pass TestModernRestartDispatch/{authorize,confirm,confirmation,posted_identity,release,operator,retain,load,retire,canceled,late_selector,exhausted_sequence}
require_pass TestModernRollbackEligibility TestModernRollbackEligibility/{ready,max_rows,no_restart,missing_head,too_many_rows,used_all,bad_digest}
require_pass TestModernRollbackEligibility/{missing_source,wrong_agent,wrong_manifest,target_source,legacy,no_compat,writes_state,floor,plan_version,generation}
require_pass TestModernRollbackEligibility/{no_intent,early,expired,signature,no_reader,selector,unreadable,late_selector,late_error,legacy_empty,legacy_source,legacy_issuer,legacy_restart}
require_pass TestRollbackWitnessArchive TestRollbackWitnessArchive/{historical_reopen,duplicate,legacy,legacy_reopen,invalid_confirmation,wrong_node,wrong_plan}
require_pass TestRollbackWitnessArchive/{missing_publish,missing_current,unsafe_directory,cancel,lost_ack,cancel_publish,changed_after_publish}
require_pass TestRollbackWitnessArchive/{read_node,read_plan,lost_pin,wrong_pin,changed_pin,late_pin_error,read_cancel,late_cancel,late_exchange,tampered}
require_pass TestInstalledWitnessOperator/{missing_confirmation_custody,missing_invocation_observer,shared_observer_custody}
require_pass TestWitnessChannels/{confirmation_custody,invocation_observer}/{missing,enrolled,listener,listener_peer,operator_client,operator_server,confirmation_client,confirmation_server,custody_client,custody_server,read_client,read_server,observer_client,observer_server}
require_pass TestWitnessChannels TestWitnessChannels/{no_enrollment,enrolled_listener,enrolled_peer,enrolled_confirmation,enrolled_custody,no_operator_pin}
require_pass TestWitnessChannels/{operator_reuse,operator_listener,operator_confirmation,operator_custody,listener_confirmation,listener_custody,shared_client,shared_server}
require_pass TestWitnessChannels/{no_listener,bad_address,no_directory,bad_node,bad_plan,canceled,wrong_node,wrong_plan,wrong_enrollment,expired,invalid}
require_pass TestInstalledWitnessOperator TestInstalledWitnessOperator/{freeze,no_listener,closed_listener,no_peer,same_identity,client_identity,no_roots}
require_pass TestInstalledWitnessOperator/{no_await,no_confirmation,no_archive,bad_node,bad_plan,no_publish,no_current,canceled,late_cancel,late_archive}
require_pass TestInstalledWitnessOperator/{await_failure,cancel_during_await,prewired_confirmation,prewired_retention,bad_registration,wrong_node,wrong_plan,enrolled_peer,enrolled_server,missing_stopped_evidence}
require_pass TestPrepareRetention TestPrepareRetention/{missing_open,wrong_node,wrong_plan,invalid,expired,future,existing,dangling,unsafe,canceled,missing_dir}
require_pass TestPrepareRetention/{parent_canceled,step_canceled,late_file,late_mode,late_entry,closed,sequence,repeat}
require_pass TestOperatorPinStore TestOperatorPinStore/{cold,duplicate,missing,invalid_digest,invalid_node,invalid_plan,unsafe_directory,canceled}
require_pass TestOperatorPinStore/{file_sync,directory_sync,late_cancel,publish_exchange,contended_publish,contended_read,wrong_node,wrong_plan,wrong_digest}
require_pass TestOperatorPinStore/{unsafe_file,hard_link,symlink,read_exchange,read_sync,read_cancel,version,duplicate_field,truncated,trailing,oversize}
require_pass TestUpgradeListenerConfirmation TestUpgradeListenerConfirmation/{confirmed,late_publication,lost_custody,pin_drift,file_drift,missing_record,registration_drift,request_drift}
require_pass TestUpgradeListenerConfirmation/{writer,no_reader,no_directory,unsafe_directory,wrong_node,wrong_plan,expired,future,enrolled_peer,enrolled_server}
require_pass TestCustodyListenerPublication TestCustodyListenerPublication/{confirmation,witness}/{publication_while_waiting,writer_directory_change,unsafe_reader_directory,existing_pin_replaced}
require_pass TestUpgradeListenerWitnessPin TestUpgradeListenerWitnessPin/{witness,operator}
require_pass TestWitnessPinCustody TestWitnessPinCustody/{cold_reopen,missing_pin,lost_ack,read_only,wrong_node,wrong_plan}
require_pass TestWitnessPinCustody/{operator_to_witness,witness_to_operator,coexistence,copied_operator_pin,copied_witness_pin,duplicate}
require_pass TestOperatorPinCustody TestOperatorPinCustody/{cold_reopen,wrong_node,wrong_plan,read_only,duplicate,wrong_archive,wrong_request_hash,wrong_echo}
require_pass TestModernRollbackHistory TestModernRollbackHistory/{swap,helper,cloned,missing,legacy,ambiguous,wrong_manifest,wrong_agent,malformed,expired,inode,issuer,reader,responder}
require_pass TestModernRollbackHistory/helper/sign_{stable,missing,operator_error,wrong_sequence,certificate,changed_restart,issuer,intent,rollback,late,changed_operator,downgrade,cancel,promotion_drift}
require_pass TestRollbackObservationVersions TestRollbackObservationVersions/{legacy,modern,cold_reopen,wrong_pin,version_unknown,version_downgrade,missing,null,zero,duplicate,unknown,offset,wrong_invocation,changed_binding,partial}
require_pass TestModernRollbackReceipt TestModernRollbackReceipt/{swap,helper,no_confirmation,source,registration,invocation,window,legacy,selector,marker,ack,observer}
require_pass TestModernRollbackReceipt/{file_sync,directory_sync,late_ack,late_marker,late_selector,late_observer,retire}
require_pass TestModernRollbackRegistration TestModernRollbackRegistration/{swap,helper,manifest,agent,legacy,unknown_compat,rollback_floor,plan}
require_pass TestModernRollbackRegistration/{observations,intent_time,issuer,unresolved,inode,generation,certificate,expired,pending,ack,identity,lock,lost,attempted,consumed}
require_pass TestModernRollbackHold TestModernRollbackHold/{verified,wrong_pid,before_dispatch,wrong_node,wrong_plan,wrong_receipt,wrong_source,wrong_generation,wrong_expiry}
require_pass TestModernRollbackHold/{wrong_authorization,helper_replaced,node_exec,changed_stack,expired,anchor,authorize_error,confirm_error,wrong_sequence,wrong_invocation}
require_pass TestModernRollbackHold/{lost_protection,process_drift,late_generation,late_journal,canceled,release_error,after_release,late_clock}
require_pass TestUpgradeIssuerLockedNext TestUpgradeCatalogLockedReview
require_pass TestUpgradeIssuerLockedNext/{stable,installed_and_retained,missing_installed_agent,wrong_installed_bytes,wrong_installed_size}
require_pass TestUpgradeIssuerLockedNext/{first_refresh,last_refresh,installed_agent_replaced,late_staging,short_grant,short_certificate}
require_pass TestUpgradeCatalogLockedReview/{initial,after_rollback,installed_and_retained,late_installed_agent_drift,replaced_releases}

require_pass TestServiceInstallUpgradeJournal
require_pass TestServiceInstallUpgradeJournal/{absent,empty,populated,file,symlink,dangling,lookup_failure}
require_pass TestServiceInstallSharedUnitDirectory TestApplyUnitDirectoryLock TestApplyConfigurationDirectoryLock \
  TestUpgradeServiceRoots TestRollbackRootMatches TestRollbackConfigLock
require_pass TestUpgradeServiceRoots/{stable,unlocked_DATA,different_DATA_open,shared_DATA,busy_units,busy_config} \
  TestUpgradeServiceRoots/{replace_units,replace_config,drop_DATA_lock,first_journal,later_publication,config_changed,reacquired_DATA}
require_pass TestRollbackRootMatches/{private,system,nil,closed,wrong_name,unclean,relative,file,missing,replacement} \
  TestRollbackRootMatches/{symlink,ancestor_symlink,ancestor_replacement,owner,group,writable,ancestor_owner,ancestor_writable}
require_pass TestRollbackConfigLock/{config,units}/{stable,competing,unlock,downgrade,replacement,content_change,closed_pin,wrong_mode}

require_pass TestRollbackUnits/forward_helper/{stable,late_job,node_transition,helper_transition,forwarding_transition,helper_invocation_drift,helper_start_drift,helper_late_restart}
require_pass TestRollbackUnits TestRollbackGroups TestUpgradeBackupFormsLocked TestUpgradeFormReplacement
# Require the complete backup comparison table, including cases before swap.
require_pass TestUpgradeBackupFormsLocked/{before,mixed,after,early,reopened,risk,unissued,no_observer,no_release_pin}
require_pass TestUpgradeBackupFormsLocked/{late_replacement,partial_swap,missing_backup,read_error,lock_lost,cancel,journal_changed}
require_pass TestUpgradeBackupFormsLocked/{missing_installed_agent,missing_staged_agent,bad_installed_digest,bad_staged_digest}
require_pass TestUpgradeBackupFormsLocked/{installed_replaced,staged_replaced,forward_with_rollback_intent,files_mixed}
require_pass TestUpgradeBackupFormsLocked/{files,rollback_files}_bad_{backup,unit,preflight}
require_pass TestUpgradeBackupFormsLocked/rollback_{partial_swap,partial_restore,before_reopen,reopened,risk}
require_pass TestUpgradeBackupFormsLocked/rollback_{missing_backup,replaced_intent,lock_lost,missing_intent}
require_pass TestUpgradeBackupFormsLocked/rollback_floor_{local,target,equal}_{before,after}
require_pass TestRollbackUnits/{forward_helper,disabled_without_forwarding,command_failure,cancelled,stopped_forwarding,running_node}
require_pass TestRollbackForwardingGroups
require_pass TestRollbackForwardingGroups/{present_empty,absent,unexpected,missing,frozen,freezing,populated,process,thread,child}
require_pass TestRollbackForwardingGroups/{wrong_path,unmanaged,unmanaged_control,unmanaged_transition}
require_pass TestUpgradeBackupFormsLocked/rollback_files_after_confirmation_fifth_group_changed
require_pass TestRollbackGroups/{both_present,wrong_helper_uid,wrong_helper_gid,helper_freeze_owner,node_freeze_group} \
  TestRollbackGroups/{slice_freeze_writable,slice_events_writable,helper_events_link}
require_pass TestUpgradeBackupFormsLocked/rollback_files_{mixed,restart,reboot,displaced_group,pending_job,late_replacement,service_lock_lost}
require_pass TestUpgradeBackupFormsLocked/rollback_files_final_{backup,live,intent,staged}_replacement
require_pass TestUpgradeBackupFormsLocked/rollback_files_final_{reboot,transition,pending_job,lock_lost,cancel}
require_pass TestUpgradeBackupFormsLocked/rollback_files_final_{displaced_group,group_read_error}

require_pass TestUpgradeBackupFormsLocked/rollback_files_after_confirmation_{backup_replacement,live_rewrite,preflight_rewrite}
require_pass TestUpgradeBackupFormsLocked/rollback_files_after_confirmation_{transition,displaced_group,lock_lost,cancel,unit_read_error,group_read_error}

# A successful parent alone does not establish that the root-owned fixture ran.
require_pass TestNodeHealthJournalReader TestNodeHealthJournalReader/{anchor,inclusive,invalid_cursor,canceled,exact_limit,overflow,stderr,failed,empty,clock}
require_pass TestUpgradeHealthJournal{,Attribution,Failure,Encoding,ManagerMetadata,Anchor,RepeatedStart} TestUpgradeHealthWindow
require_pass TestUpgradeHealthStage TestUpgradeHealthStage/{stable,plan,previous_start,different_invocation,exit,expired,late,process_drift,canceled}
require_pass TestUpgradeHealthStage/{ack_stable,ack_sequence,ack_node,ack_plan,ack_authorization,ack_invocation,ack_generation,ack_lost_lock,ack_clock_back,ack_marker_exchange,ack_revoked}
require_pass TestUpgradeStartHelper TestUpgradeStartHelper/{stable,forwarding,boot,invalid_boot,pid,start,digest,executable,unpinned,helper_pid,helper_transition,helper_group,forwarding_transition,forwarding_missing,forwarding_added}
require_pass TestReopenIdentity TestReopenIdentity/{stable,shared_data,busy,missing_identity,certificate,revoked,pending}
require_pass TestUpgradeSwapFiles TestUpgradeSwapFiles/{stable,unmanaged,residue,wrong_mode,partial,changed_original,changed_backup,authority,canceled,lost_data,lost_units,lost_config,staged_replaced,late_original,late_cancel,helper_sync,node_sync,forwarding_sync,preflight_sync,units_sync,config_sync}
require_pass TestUpgradeManagerCurrent/{current,unmanaged,missing,stale,duplicate,malformed,truncated,error,canceled,forwarding,helper}
require_pass TestUpgradeSwapReload TestUpgradeSwapReload/{missing_reader,stale_manager,stable,unmanaged,missing_before,missing_check,canceled,authority,verify_network,verify_helper,verify_node,verify_cancel,pre_transition,pre_authority,reload_failure,reload_cancel,fragment,dropin,node_started,helper_started,forwarding_change,boot,late_authority,late_cancel}
require_pass TestHelperStop TestHelperStop/{stable,unmanaged,boot,original,active_node,before_error,before_drift,canceled,authority,clock_error,clock_zero,stop_error,stop_cancel,late_authority,after_error,after_boot,node_transition,forwarding_transition,helper_early,helper_future,clock_backwards,stop_deadline,root_missing,slice_missing,group_drift,unit_drift,record_error,record_cancel,record_drift,late_cancel,late_drift}
require_pass TestFreezeHandoff TestFreezeHandoff/{stable,drain,checkpoint,thaw,cancel_drain,expire_revalidation,stale_prefix,stage_residue,record_sync,directory_sync,expire_sync,intent_replaced,cancel_sync,lost_lock}
require_pass TestUpgradeHelperHealth/stack_limits_{missing,different,error,timeout,cancel,drift,restart,authority}
require_pass Test{Restored,Upgrade}HelperHealth/stack_{ok,wrong,missing,before,after,final,restart,inode,timeout}
require_pass TestRestoredHelperHealth TestRestoredHelperHealth/{stable,envelope,grant,original,helper_early,helper_future,restart,executable,boot,active_node,late_node,late_forwarding,forwarding,observation_error,process_drift,memory_drift,generation_error,generation_digest,preflight,stack,cgroup,cgroup_drift,clock_error,clock_backwards,deadline,probe_timeout,authority,late_authority,canceled,reused_cgroup,changed_device,target_digest,target_generation}
require_pass TestStartRestoredHelper TestStartRestoredHelper/{envelope,missing_continuity,stable,wrong_stop,changed_stop,prepare,lost_reply,dispatch_timeout,node_transition,node_control,forwarding_control,late_authority,probe_timeout,canceled}
require_pass TestStartRestoredHelper/{modern,missing_boundary,missing_release,missing_envelope_hooks,boundary_error,old_invocation,release_error,release_cancel,release_guard,release_deadline,released}
require_pass TestRestoreUpgradeFiles TestRestoreUpgradeFiles/{stable,unmanaged,mixed,original,residue,changed_original,changed_backup,authority,canceled,lost_data,lost_units,lost_config,staged_replaced,late_original,late_backup,late_cancel,helper_sync,node_sync,forwarding_sync,preflight_sync,units_sync,config_sync}
require_pass TestStopUpgradeCandidate TestStopUpgradeCandidate/{stable,retained,unmanaged,missing_root,missing_slice,missing_transition,late_transition,reused_inode,missing_inode,active_node,node_transition,forwarding_transition,bad_invocation,canceled,authority,process_drift,memory_drift,invocation_drift,intent_error,nil_journal,journal_error,late_journal,lost_reply,root_changed,slice_changed,node_changed,helper_changed,forwarding_changed,late_drift}
require_pass TestRecoverStartedCandidate/{missing_resources,resources_before_append,resources_after_append,resources_before_stop}
require_pass TestModernRestartDispatch/{missing_hierarchy,hierarchy_before,hierarchy_after}
require_pass TestTargetResourceContinuity/transition_{retained,created,stopped_drift,device,node_inode,helper_inode,supervisor_inode,root,slice,forwarding,persistent,smoke,supervisor,limit,extra_member,missing_node,frozen}
require_pass TestTargetResourceContinuity/{failed_advance,failed_missing_target,failed_missing_identity,failed_zero_identity,failed_verified,failed_wrong_link}
require_pass TestTargetResourceContinuity/{failed_pending,failed_reopen,failed_replaced_supervisor,failed_changed_invocation,failed_intent_during_probe}
require_pass TestRecoverStartedCandidate TestRecoverStartedCandidate/{success,intent,lost_reply,late_journal,verify,reload,reload_authority,reload_marker,reload_files}
require_pass TestRestoreStoppedSwap TestRestoreStoppedSwap/{mixed,units_pin,config_pin,reopen,backup,authority,late_journal,late_files,verify,reload,transition,reload_authority,reload_marker,reload_files,reload_transition}
require_pass TestRollbackIntentRecord TestRollbackIntentRecord/{plan,intent,staged,admission_closed,helper_quiescent,helper_stopped,swap_intent,swapped,helper_started,helper_verified,admission_reopen_intent,node_started,node_verified,completed,wrong_prefix,stale_snapshot,existing_record,rollback_failed,receipt,empty_reopen,torn_reopen,stage_residue,existing_marker,ack_temp,revoked,lost_authority,late_authority,canceled,late_cancel,record_sync,attempt_sync,record_replaced,late_marker,late_reopen,lost_lock}
require_pass TestRollbackSwapReview TestRollbackSwapReview/{mixed,residue,backup_replaced,unknown,late_change}
require_pass TestPreparedUpgradeJournal TestPreparedUpgradeJournal/{fresh,existing,rollback,changed_record,changed_stage,pending}
require_pass TestUpgradePreflightHandoff TestUpgradePreflightHandoff/{before_replay,initial,after_rollback,callback_failure,no_approval,no_review,document,journal,release,missing_issuance,canceled,unlocked,late_unlock,late_pending,late_replacement,changed_certificate,changed_host,changed_generation,changed_agent,probe_error,late_cancel}
require_pass TestPrepareUpgradeRoots TestPrepareUpgradeRoots/{fresh,existing,stage_only,backups_only,stage_residue,stage_symlink,backup_symlink,backup_mode,backup_owner,unlocked,canceled,authority,stage_sync,backup_sync,data_sync,late_cancel,late_authority,late_unlock,stage_replaced,backup_replaced,late_residue,data_replaced}
require_pass TestUpgradeOriginals TestUpgradeOriginals/{stable,canceled,changed_unit,changed_preflight,missing_unit,linked_unit,directory_mode,directory_replaced,wrong_initial}
require_pass TestUpgradeConfigRecords TestUpgradeConfigRecords/{initial,upgraded,trust,node_source,helper,node_ca,ticket_hash,invalid_receipt}
require_pass TestUpgradePublicationChain TestUpgradePublicationChain/{initial,after_rollback}
require_pass TestPublishUpgradePlan TestPublishUpgradePlan/{initial,prior,invalid,stale,collision,symlink,pending,canceled,authority,root_refused,plan_sync,attempt_sync,journal_sync,data_sync,plan_replaced,prior_replaced,late_marker,late_cancel,late_authority,lost_lock}
require_pass TestPublishUpgradeBackups TestPublishUpgradeBackups/{stable,unmanaged,existing,residue,backup_mode,backup_owner,unit_mode,unit_bytes,preflight_bytes,wrong_initial,forwarding,canceled,authority,forwarding_sync,helper_sync,node_sync,preflight_sync,directory_sync,late_cancel,late_authority,live_replaced,backup_replaced,backup_changed,directory_replaced,late_extra}
require_pass TestUpgradeIntentRecord TestUpgradeIntentRecord/{stable,wrong_prefix,stale_snapshot,existing_record,stage_residue,existing_marker,ack_temp,lost_authority,late_authority,record_sync,attempt_sync,record_replaced,late_marker,late_cancel,lost_lock,heartbeat,agent_replaced,late_revocation}
require_pass TestStageUpgradeRelease TestStageUpgradeRelease/{stable,large,existing,empty,symlink,old_digest,wrong_size,wrong_bytes,source_mode,source_owner,source_link,old_bytes,canceled,authority,file_sync,directory_sync,parent_sync,late_cancel,late_authority,old_replaced,source_changed,target_replaced,target_corrupt,extra}
require_pass TestStagedRecord TestStagedRecord/{stable,wrong_prefix,stale_snapshot,existing_record,stage_residue,existing_marker,ack_temp,lost_authority,late_authority,record_sync,attempt_sync,record_replaced,late_marker,late_cancel,lost_lock,heartbeat,agent_replaced,late_revocation}
require_pass TestAdmissionClosedRecord/{agent_exclusion,agent_unlock,agent_downgrade}
require_pass TestAdmissionClosedRecord/{heartbeat,agent_replaced,late_revocation}
require_pass TestAdmissionClosedRecord TestAdmissionClosedRecord/{stable,wrong_prefix,stale_snapshot,existing_record,stage_residue,existing_marker,ack_temp,lost_authority,late_authority,record_sync,attempt_sync,record_replaced,late_marker,late_cancel,lost_lock}
require_pass TestAdmissionStop TestAdmissionStop/{stable,unmanaged,at_dispatch,at_sample,boot,original,invocation,cgroup,before_error,before_drift,canceled,authority,clock_error,clock_zero,stop_error,stop_cancel,late_authority,after_error,after_boot,helper_transition,forwarding_transition,node_early,node_future,clock_backwards,stop_deadline,helper_exec,memory_drift,unit_drift,record_error,record_cancel,record_drift,late_cancel,late_drift}
require_pass TestHelperQuiescentRecord TestHelperQuiescentRecord/{stable,wrong_prefix,stale_snapshot,existing_record,stage_residue,existing_marker,ack_temp,lost_authority,late_authority,record_sync,attempt_sync,record_replaced,late_marker,late_cancel,lost_lock}
require_pass TestHelperStoppedRecord TestHelperStoppedRecord/{stable,wrong_prefix,stale_snapshot,existing_record,stage_residue,existing_marker,ack_temp,lost_authority,late_authority,record_sync,attempt_sync,record_replaced,late_marker,late_cancel,lost_lock}
require_pass TestSwapIntentRecord TestSwapIntentRecord/{stable,wrong_prefix,stale_snapshot,existing_record,stage_residue,existing_marker,ack_temp,lost_authority,late_authority,record_sync,attempt_sync,record_replaced,late_marker,late_cancel,lost_lock}
require_pass TestSwappedRecord TestSwappedRecord/{stable,wrong_prefix,stale_snapshot,existing_record,stage_residue,existing_marker,ack_temp,lost_authority,late_authority,record_sync,attempt_sync,record_replaced,late_marker,late_cancel,lost_lock}
require_pass TestHelperDispatch TestHelperDispatch/{stable,unmanaged,boot,observe_error,prepare_error,late_observe,node_drift,helper_drift,forwarding_drift,control_drift,missing_node,missing_helper,missing_forwarding,extra_forwarding,future_node,future_helper,future_forwarding,clock_error,clock_zero,canceled,prepare_cancel,start_error,start_cancel,start_timeout,start_backwards,record_error,record_timeout,record_backwards,late_cancel,last_tick}
require_pass TestHelperDispatchBoundary TestHelperDispatchBoundary/{stable,lower,upper,zero,replay,future,error,cancel,clock_error,clock_backwards,boundary_timeout,start_backwards,start_timeout,record_backwards,record_timeout,last_tick}
require_pass TestHelperDispatchBoundary/{recheck_error,recheck_drift,recheck_timeout,recheck_backwards,recheck_cancel}
require_pass TestStartRestoredHelper/release_regression
require_pass TestUpgradeStageObserver/{boundary_late_guard,boundary_late_identity,release_late_guard,release_late_identity,release_final_error,release_final_expired,release_final_regression,release_final_canceled,release_final_reentrant}
require_pass TestHelperDispatchPeers TestHelperDispatchPeers/{stable,boot,node_transition,node_control,forwarding_transition,forwarding_control}
require_pass TestHelperStartedRecord TestHelperStartedRecord/{stable,wrong_prefix,stale_snapshot,existing_record,stage_residue,existing_marker,ack_temp,lost_authority,late_authority,record_sync,attempt_sync,record_replaced,late_marker,late_cancel,lost_lock}
require_pass TestHelperVerifiedRecord TestHelperVerifiedRecord/{stable,wrong_prefix,stale_snapshot,existing_record,stage_residue,existing_marker,ack_temp,lost_authority,late_authority,record_sync,attempt_sync,record_replaced,late_marker,late_cancel,lost_lock}
require_pass TestUpgradeHelperHealth TestUpgradeHelperHealth/{stable,envelope,grant,original,helper_early,helper_future,restart,executable,boot,active_node,late_node,late_forwarding,forwarding,observation_error,process_drift,memory_drift,generation_error,generation_digest,preflight,stack,cgroup,cgroup_drift,clock_error,clock_backwards,deadline,probe_timeout,authority,late_authority,record_error,record_timeout,canceled}
require_pass TestUpgradeStartWindow/{prepare,verify}_{restart,late_restart,generation,probe_error,probe_deadline,probe_exchange}
require_pass TestUpgradeStartWindow/stage_one_generation
require_pass TestUpgradeStartWindow/{agent_lock_missing,agent_lock_lost,agent_lock_downgraded}
require_pass TestUpgradeReopen/{lock_before_rename,lock_between_syncs,lock_after_rename}
require_pass TestUpgradeReopen TestUpgradeReopen/{stable,wrong_prefix,stale_snapshot,stage_residue,existing_marker,ack_temp,lost_authority,late_authority,racing_marker,late_cancel,intent_sync,attempt_sync,pending_sync,stage_sync,state_sync,final_sync}
require_pass TestUpgradeStartWindow TestUpgradeStartWindow/{stable,stage_one_missing,stage_one_restart,stage_one_forwarding,stopped_memory,host_memory,before_dispatch,after_dispatch,invalid_grant,other_data,lost_units,lost_config,lost_data,authority,late_authority,deadline,stopped_drift,helper_drift,start_error,record_error,missing_ack,marker_exchange,identity_exchange,late_exchange,canceled,late_deadline}
require_pass TestControlledHeartbeat TestControlledHeartbeat/{accepted,deferred,revoked,uncertain,canceled}
require_pass TestRunRefusesStartWhenBucketVersioningRequiredAndUnmet TestRunStopsOnVerifiedRevocationAndStaysStopped TestRunRetriesTransientUnavailability
require_pass TestUpgradeStartWindow/{release_missing,release_error,release_deadline,release_cancel,release_authority,release_ack_exchange,release_marker_exchange,release_progress}
require_pass TestUpgradeStartWindow/{accept_error,accept_pid,grant_error,grant_deadline,grant_identity,grant_state,grant_drift,grant_generation,grant_missing,cp_mismatch,post_grant_restart}
require_pass TestUpgradeStartWindow/{publication_missing,publication_error,publication_pid,publication_ack,publication_exchange,publication_ctime,publication_deadline}
require_pass TestUpgradeStartWindow/{verify_error,verify_deadline,verify_cancel,verify_ack_exchange,verify_authority,verify_missing}
require_pass TestNodeVerifiedRecord TestNodeVerifiedRecord/{stable,after_rollback,before_started,started_sync,started_exchange,pending_exchange,journal_exchange,lost_lock,canceled,race_create,file_sync,directory_sync,late_cancel,late_pending,late_journal,late_started,late_record,late_lock,post_started,post_exchange}
require_pass TestNodeStartRecord TestNodeStartRecord/{stable,after_rollback,preexisting,missing_reopen,broken_chain,unauthorized,wrong_root,wrong_plan,missing_pending,wrong_pending,stale_snapshot,pending_exchange,journal_exchange,lost_lock,canceled,race_create,file_sync,directory_sync,late_cancel,late_pending,late_journal,late_record,late_lock,post_exchange}
require_pass TestUpgradeAgentLock TestUpgradeAgentLock/{stable,missing,busy,shared,mode,owner,group,hardlink,symlink,fifo}
require_pass TestUpgradeAgentLock/{nonempty,state_mode,state_owner,lock_lost,downgraded,replaced,mode_drift,other_state,closed_state}
require_pass TestCaptureUpgradeStart TestCaptureUpgradeStart/{stable,zero,last_usable,negative,exhausted,duplicate_sequence}
require_pass TestCaptureUpgradeStart/{node,server,server_ca,node_ca,certificate,expires,authorization,plan}
require_pass TestCaptureUpgradeStart/{identity_mode,identity_owner,identity_link,identity_symlink,state_mode}
require_pass TestCaptureUpgradeStart/{busy,missing_lock,lock_mode,shared_data,revoked,ack,temporary,canceled}
require_pass TestCaptureUpgradeStart/{late_identity,late_sequence,late_lock,late_pending,late_state,late_revoked}
require_pass TestCaptureUpgradeStart/{late_ack,late_temporary,late_data_unlock,late_cancel,late_plan,late_error}
require_pass TestUpgradeOrphanAcknowledgement TestUpgradeOrphanAcknowledgement/{final,temporary,dangling}
require_pass TestUpgradeNodeHealthAck TestUpgradeNodeHealthAck/{stable,missing,torn,whitespace,duplicate,node,invocation,generation,sequence,authorization,plan,invalid_expected,missing_pending,changed_pending,terminal_pending,ack_mode,pending_mode,wrong_owner,wrong_group,hard_link,symlink,fifo,temporary,state_mode,shared_lock,replaced_ack,replaced_pending,replaced_state,late_temporary,changed_bytes,mode_drift,lock_lost,inspection_error,canceled,sync_error,sync_exchange}
require_pass TestRunningUpgradeGroups{,/stable,/node_extra,/supervisor_extra,/helper_extra,/node_child,/supervisor_child,/helper_child,/slice_freezing,/helper_frozen,/node_empty,/supervisor_threaded,/node_link}
require_pass TestRunningUpgradeUnits/{node_replaced,supervisor_replaced}
require_pass TestRunningUpgradeProcessLifetime{,/neither,/node,/helper,/cancel}
require_pass TestRunningUpgradeUnits/{node_kill_signal,node_restart_signal,node_final_signal,node_sighup,node_final_missing}
require_pass TestActiveHelperPin/{helper_kill_signal,helper_restart_signal,helper_final_signal,helper_sighup,helper_final_missing}
require_pass TestUpgradeActivatingHelper TestNodeUnitStopsCleanlyOnRevocation
require_pass TestHelperPolicyWithoutMemoryLimit{,/continue,/stop,/kill,/missing,/duplicate,/other_pid,/other_group,/unexpected_limit,/truncated}
require_pass TestVerifyHelperMemoryValues TestHelperUnitRendersOOMPolicyContinueByDefault TestOOMPolicyDefaultKeepsOptedInPlans
require_pass TestActiveHelperPin/{helper_oom_stop,helper_oom_kill,helper_oom_missing,helper_oom_duplicate}
require_pass TestRunningUpgradeUnits/{node_stop_timeout,node_stop_missing,node_survivors,node_remain}
require_pass TestActiveHelperPin/{helper_stop_timeout,helper_stop_missing,helper_survivors,helper_remain}
require_pass TestRunningUpgradeUnits/{node_success_extra,node_success_empty,node_prevent_missing,node_prevent_wrong,node_force_revoked,node_force_missing}
require_pass TestActiveHelperPin/{helper_success_extra,helper_prevent_extra,helper_force_extra,helper_success_missing}
require_pass TestRunningUpgradeUnits/{node_limit_interval_missing,node_limit_interval_disabled,node_limit_interval_changed,node_limit_interval_duplicate,node_limit_burst_missing,node_limit_burst_disabled,node_limit_burst_changed,node_limit_burst_duplicate}
require_pass TestRunningUpgradeUnits/{node_restart_policy,node_restart_delay,node_kill_mode,node_kill_missing}
require_pass TestActiveHelperPin/{helper_limit_interval_missing,helper_limit_interval_disabled,helper_limit_interval_changed,helper_limit_interval_duplicate,helper_limit_burst_missing,helper_limit_burst_disabled,helper_limit_burst_changed,helper_limit_burst_duplicate}
require_pass TestActiveHelperPin/{helper_restart_policy,helper_restart_delay,helper_kill_mode,helper_restart_missing}
require_pass TestUpgradeNodeStart TestRunningUpgradeUnits TestUpgradeReportGeneration
require_pass TestUpgradeLegacyReleaseCatalog TestUpgradeLegacyReleaseCatalog/{initial_absent,target_absent,initial_digest_v1,target_digest_v1,corrupt_initial}
require_pass TestUpgradeSourcePolicy TestUpgradeSourcePolicy/{completed,rolled_back,lower_floor,policy,controllers,reboot,host_pin,missing_target,agent}
require_pass TestUpgradeHealthJournalLegacy TestUpgradeHealthJournalLegacy/{stable,boundary,short,one,plain,prefix,suffix,manager,pid,invocation,duplicate,late_failure,lost_anchor}
require_pass TestActiveHelperPin TestActiveHelperPin/{stable,pid,invocation,changed,failure,restart,invocation_drift,start_drift}
require_pass TestRunningUpgradeUnits/{helper_missing,helper_failed,helper_restarted,helper_invocation_drift,helper_start_drift,helper_late_restart}
require_pass TestLegacyNodeSource TestLegacyNodeSource/{stable,unknown,modern,wrong_agent,wrong_manifest,wrong_release,changed_history,changed_plan,changed_preflight,missing_target,retained_target,generation,envelope,floor,authorization}
require_pass TestReviewLegacyNode TestReviewLegacyNode/{stable,unknown_source,modern_source,other_archive,plan,previous_start,invocation,plain,short,exit,anchor,expired,late,helper,helper_invocation,forwarding,node_executable,process_drift,generation,cgroup,canceled}
require_pass TestReviewLegacyNode/restart_watch_{anchor,dispatch,process,generation,journal,expired,receipt,prefix,form,times,retain,late_marker,late_cancel,late_clock}
require_pass TestReviewLegacyNode/restart_{same_tick,early_invocation,late_invocation,dispatch_clock_error,dispatch_regression,return_clock_error,return_regression}
require_pass TestReviewLegacyNode/restart_watch_{early_invocation,late_invocation,behind_witness,dispatch_expired,return_expired}
require_pass TestReviewLegacyNode/restart_{swap,candidate,modern,marker,ack,revoked,lock,unlock,clock_regression,chain,early_start,dispatch,helper_drift,authority,late_marker,wait,timeout,cancel,late_authority,late_journal,late_clock}
require_pass TestReviewLegacyNode/receipt_{swap,candidate,missing_health,inode,generation,target,verified_at,marker,ack,journal,prior_plan,intent_time,altered_form,lost_before,lost_after,receipt_sync,receipt_dir,late_marker,late_cancel,receipt_exchange,process_drift}
require_pass TestReviewLegacyNode/receipt_{swap,candidate}/signed_replay
require_pass TestReviewLegacyNode/receipt_{swap,candidate}/signed_replay/{cold_recovery,stale_observation,stale_successor,late_predecessor}
require_pass TestReviewLegacyNode/receipt_observer_{missing,error,historical,receipt,journal,dispatch,window,baseline,generation,late}
require_pass TestRunningUpgradeUnits/{result_failure,result_missing,start_equal,restarted,restart_format,restart_missing,restart_duplicate,invocation_zero,invocation_upper,invocation_short,invocation_nonhex,invocation_missing,invocation_duplicate,start_zero,start_format,start_late,start_overflow,start_missing,start_duplicate,late_restart,invocation_drift,start_drift}
require_pass TestRunningUpgradeUnits/{stable,disabled,forwarding,node_stopped,no_node_group,shared_pid,node_transition,helper_transition,forwarding_transition,pending_job,boot_change,health_pid,wrong_digest,wrong_executable,canceled,cgroup_change}
require_pass TestUpgradeReportGeneration/{exact,policy_only,plan_version,changed_grant,changed_source,expired_at_intent,changed_target,prior_helper,reused_inode,missing_cgroup,cgroup_device,boot,workspace,profile,preflight,kernel,envelope_missing,envelope_capacity,node_executable,artifacts_missing,firecracker,jailer,guest_kernel,initrd,rootfs,data_disk,signed_stack_change}
require_pass TestUpgradeReportIssuerEvidence TestUpgradeReportIssuerEvidence/{verified,changed_head,ignored_failure,canceled}
require_pass TestUpgradeCompletionRecords TestUpgradeCompletionRecords/{missing_verified,altered_started,extra,existing_completion,existing_receipt,intent,short_times,unordered,future,generation,preflight,unit,missing_stamp,alias,target_size,prior_plan}
require_pass TestRecordRollbackFailure TestRecordRollbackFailure/{swap,candidate,marker,ack,journal,prior_plan,intent_time,unverified_generation,altered_form,lost_before,lost_after,receipt_sync,receipt_dir,late_marker,late_cancel,receipt_exchange}
require_pass TestReviewUnverifiedLocked TestReviewUnverifiedLocked/{dispatch,health,missing_marker,wrong_marker,receipt_pin,manifest_pin,unit_inode,agent_inode,receipt_link,witness_drift,receipt_exchange,marker_exchange,lock_lost}
require_pass TestReviewRollbackFailureLocked TestReviewRollbackFailureLocked/{swap,candidate,marker,ack,old_bytes,target_bytes,unit,backup,receipt_pin,manifest_pin,wrong_link,wrong_inode,missing_issuance,witness,receipt_exchange,lock_lost}
require_pass TestModernRollbackProposal TestModernRollbackProposal/{swap,candidate,prior_attempt,no_approval,wrong_agent,no_observer,observation_error,missing_confirmation}
require_pass TestModernRollbackProposal/{no_operator,operator_error,issuer,operator_drift,observation_drift,wrong_invocation,wrong_start,wrong_pid}
require_pass TestModernRollbackProposal/{selector,selector_error,late_selector,cancel,late_cancel,marker,ack,legacy_fallback}
require_pass TestReviewRolledBackLocked TestReviewRolledBackLocked/{swap,candidate,marker,ack,revoked,old_bytes,target_bytes,unit,backup,receipt_pin,manifest_pin,agent_pin,generation_pin,wrong_link,wrong_inode,wrong_generation,wrong_cgroup,future,missing_issuance,witness,receipt_exchange,lock_lost,live_generation,process_drift,late_journal,late_lock,late_revocation,late_unit,inactive,missing_invocation}
require_pass TestReviewRolledBackLocked/proposal_{swap,candidate,latest,approval,proof,witness,late_head,late_journal,late_lock,process_drift,missing_issuance}
require_pass TestInventoryCurrentLocked TestInventoryCurrentLocked/{initial,after_rollback,deleted_suffix,wrong_latest,missing_archive,malformed_archive,observer,scanner,pin_exchange,pin_rewrite,archive_exchange,archive_rewrite,unlock,journal_exchange,compete,wrong_key,wrong_node,same_directory,data_archive,data_pins,sync_drift}
require_pass TestInventoryFirstReportLocked TestInventoryFirstReportLocked/{stable,stale_latest,wrong_capability,marker_exchange,archive_exchange,planning}
require_pass TestStoredIssuerReview TestStoredIssuerReview/{stable,early_archive,late_archive,late_pin,late_marker,late_journal,late_signature,missing_fetch,stale_latest}
require_pass TestUpgradeInventoryArchive TestUpgradeInventoryArchive/{reopen,bad_length,empty_frame,aggregate,empty,duplicate,challenge,oversized,too_many,malformed,signature,wrong_node,wrong_key,wrong_digest,trailing,truncated,unsafe_directory,unsafe_file,foreign_owner,symlink,hardlink,file_sync,directory_sync,late_exchange,late_write,canceled}
require_pass TestUpgradeInventoryPins TestUpgradeInventoryPins/{reopen,read_drift,advance_drift,compete,stale,cycle,branch,unsafe_directory,unsafe_file,symlink,hardlink,extra,malformed,gap,wrong_anchor,foreign_owner,file_sync,directory_sync,canceled,late_cancel,missing_sync,bad_hash}
require_pass TestInstalledRollbackHead TestInstalledRollbackHead/{initial,forwarding,after_completion,compact,compact_after,compact_only,staged_digest,staged_inode,helper_digest,helper_size,prior_agent,prior_inode,cgroup,generation,body,owner,mode,device,inode,size,order,missing,extra}
require_pass TestRecordUnverified TestRecordUnverified/{dispatch,health,verified,prior_plan,intent,future,short_times,generation,target_size,unit,backup,lost_before,lost_after,receipt_sync,receipt_dir,late_cancel,receipt_exchange}
require_pass TestUpgradeCompletionWrite TestUpgradeCompletionWrite/{stable,publication,wrong_generation,backup,missing_ack,lost_before,stage_sync,stage_dir,lost_between,ack_exchange,receipt_sync,receipt_dir,late_cancel,lost_after,receipt_exchange}
require_pass TestRollbackSuccessor
require_pass TestRollbackSnapshotHistory/candidate/sign_stable/store_{process_exit,exit_written,exit_file_sync,exit_directory_sync,reopen,duplicate,wrong_node,wrong_plan,wrong_digest,stale_digest,truncated,trailing,symlink,hardlink,foreign_owner,unsafe_file,unsafe_directory,cancel_read,cancel_write,dispatch,generation,anchor,journal,oversized,receipt,historical,file_sync,directory_sync,late_exchange,late_write,late_cancel,read_sync}
require_pass TestRollbackSnapshotHistory/candidate/sign_stable/recover_{lost_reply,pin_exit_written,pin_exit_file_sync,pin_exit_directory_sync,stale_latest,wrong_predecessor,intervening,missing_previous,missing_next,uncommitted,competing_head,observer,no_approval,no_issuer,health,late_health,late_issuer,late_previous,late_next,late_pin,late_cancel,pin_sync,archive_sync,compete}
require_pass TestSignedTerminalRetirement TestSignedTerminalRetirement/{stable,other_inode,stale_latest,signature,challenge,missing_proof,reordered_proofs,missing_publisher,missing_source,install_drift,rollback_drift,wrong_authorization,wrong_ack,late_proof,late_catalog,late_exchange,canceled}
require_pass TestUpgradeTerminalRetirement TestUpgradeTerminalRetirement/{stable,refused,wrong_node,wrong_plan,wrong_receipt,wrong_authorization,wrong_outcome,install_drift,missing_history,broken_chain,journal_exchange,reappeared,replaced,ack_reappeared,canceled,residue,state_sync,stage_sync,cleanup_sync,late_cancel}
require_pass TestUpgradeTerminalPublication TestUpgradeTerminalPublication/{stable,stage_residue,publication,receipt,missing_ack,ack_temp,lost_authority,pending_exchange,ack_exchange,terminal_exchange,late_cancel,file_sync,stage_sync,exchange_state_sync,exchange_stage_sync,retire_state_sync,retire_stage_sync,cleanup_sync}
require_pass TestUpgradeCompletionFiles TestUpgradeCompletionFiles/{ordinary,forwarding,missing_completion,generation,target_digest,target_replacement,unit_replacement,backup_inode,device,mode,owner,group,body,missing_stamp,extra_stamp,missing_live,duplicate_path,foreign_path,missing_forwarding}
require_pass TestUpgradeFirstReportFiles/live_{stable,compact,receipt_inode,receipt_generation,process,invocation,start,cgroup,digest,unit,target,stale,refusal,capability,rows}
require_pass TestUpgradeFirstReportFiles TestUpgradeFirstReportFiles/{stable,bad_backup,old_live_unit,bad_preflight,bad_target,changed_proof,early_old_replacement,late_target_replacement,late_backup_replacement,late_unit_replacement,late_preflight_rewrite}
require_pass TestUpgradeFirstReportLockedJournal TestUpgradeFirstReportLockedJournal/{stable,other_path,other_device,other_inode}
require_pass TestUpgradeFirstReportWitness TestUpgradeFirstReportWitness/{stable,second_marker_replacement,late_marker_replacement,wrong_authorization,planning,planning_signature,wrong_issuer,wrong_witness,second_observation_drift}
require_pass TestUpgradeCurrentResponderJournal TestUpgradeCurrentResponderJournal/{initial,after_rollback,between_challenges,second_challenge_drift}
require_pass TestUpgradeCurrentResponderLocked TestUpgradeCurrentResponderLocked/{initial,after_rollback,unlocked,shared,other_DATA,custom_scanner}
require_pass TestUpgradeCurrentResponderLocked/{first_replacement,last_replacement,sign_replacement,sign_pending,sign_rename,first_unlock,sign_unlock,last_unlock}
require_pass TestUpgradeFreezer{Pin,Control,Binding}
require_pass TestUpgradeFreezerPin/{independent_request_and_acknowledgement,closed_pin,empty_request,short_request,invalid_request,extra_request} \
  TestUpgradeFreezerPin/{empty_events,unpopulated,invalid_frozen,short_events,duplicate_frozen,extra_bytes,wrong_device,wrong_inode,nil_root} \
  TestUpgradeFreezerPin/{group,request,events}_{replacement,symlink,writable,owner} \
  TestUpgradeFreezerPin/{request,events}_{group,hard_link}
require_pass TestUpgradeFreezerControl/{success,delayed_events,existing_request,inherited_freeze,already_frozen} \
  TestUpgradeFreezerControl/{initial_read_failed,initial_ownership_lost,cancel_in_initial_read,freeze_rejected} \
  TestUpgradeFreezerControl/ambiguous_freeze_{pending,complete,ownership_lost} \
  TestUpgradeFreezerControl/{cancel_in_write,cancel_while_waiting,cancel_during_ownership_check,freeze_timed_out} \
  TestUpgradeFreezerControl/{ownership_lost_while_waiting,transient_ownership_loss_while_waiting,transient_state_read_failure,request_disappears_and_returns_while_waiting} \
  TestUpgradeFreezerControl/{inventory_failed,canceled_in_inventory,DATA_lost_in_inventory,ownership_lost_in_inventory,request_lost_in_inventory,owner_read_failed} \
  TestUpgradeFreezerControl/{thaw_rejected,ambiguous_thaw,thaw_read_failed,ownership_lost_after_thaw,request_replaced_after_thaw}
require_pass TestUpgradeFreezerBinding/{forward_unchanged,wait_grant_expired} \
  TestUpgradeFreezerBinding/{publish,final}_{request_changed,event_changed,grant_expired} \
  TestUpgradeFreezerBinding/{publish_DATA_unlocked,final_intent_replaced} \
  TestUpgradeFreezerBinding/{freeze,thaw}_{request_changed,grant_expired,intent_replaced,journal_replaced,DATA_unlocked}

require_pass TestUpgradeForwardObservations TestUpgradeStoppedResourceContinuity
require_pass TestWriterStackJournal TestWriterStackJournal/{advance,rollback_swap,rollback_helper,wrong_plan,unresolved,replaced,lost_ownership,wrong_direction}
require_pass Test{Target,Restored}ResourceContinuity/{replaced_supervisor,replaced_persistent}
require_pass TestTargetResourceContinuity TestTargetResourceContinuity/{advance,swapped,rollback,reopen,pending,wrong_link,diagnostic,source,stamp} \
  TestTargetResourceContinuity/{changed_process,invocation,device,original_group,other_group,advance_during_probe,regress_during_probe,late_limit,late_invocation}
require_pass TestRestoredResourceContinuity TestRestoredResourceContinuity/{swap_intent,helper_started,swapped,helper_verified,pending,reopen,broken_link} \
  TestRestoredResourceContinuity/{missing_intent,forward_reader,old_group,device,other_group,candidate,old_process} \
  TestRestoredResourceContinuity/{copied_source,changed_stamp,other_invocation,other_process,late_process,late_limit,late_journal}
require_pass TestUpgradeForwardObservations/authority_before_stack TestUpgradeForwardObservations/stack_{missing,error,invalid,full,inode,cancel,restart,replacement,limit}
require_pass TestStoppedStackUncertainty TestStoppedStackUncertainty/{target,restored}/{unavailable,empty,wrong_scope,wrong_digest,digest_with_error,canceled}
require_pass TestUpgradeForwardObservations/policy_{only,drift,invalid,limit}
require_pass TestUpgradeForwardObservations/unmanaged_group
require_pass TestUpgradeForwardObservations/forwarding_{present,absent,missing,unexpected,wrong_path,busy,frozen,appeared,replaced,thread}
require_pass TestUpgradeStoppedResourceContinuity/{stage5,stage10}/forwarding_{static,present,unexpected,missing_group,late_replacement,between_reviews}
require_pass TestUpgradeForwardObservations/authority_before_{inventory,probe,host}
require_pass TestUpgradeForwardWorkspace/{runtime_cleared_during_check,runtime_became_checkpoint,stable_runtime,stable_checkpoint}
require_pass TestUpgradeForwardWorkspace/grant_expired_{during_check,in_revalidate}

require_pass TestColdInstallationObserver TestColdInstallationObserver/{stable,wrong_installation,missing_plan,plan_replaced,lock_lost,lock_replaced,failed_observation,no_observation,review_error,late_journal,late_workspace,late_cancel}

# Keep the evidence visible in the hosted log tail.
printf '%s\n' "${verified[@]}" | LC_ALL=C sort -u | awk '
  /\// { subtests++ }
  /^TestUpgradeFreezerPin\// { pins++ }
  /^TestUpgradeFreezerControl\// { controls++ }
  /^TestUpgradeFreezerBinding\// { bindings++ }
  END {
    printf "Verified %d distinct required passes (%d top-level tests, %d subtests)\n", NR, NR-subtests, subtests
    printf "Freezer subtests passed (%d pin, %d control, %d binding)\n", pins, controls, bindings
  }'
