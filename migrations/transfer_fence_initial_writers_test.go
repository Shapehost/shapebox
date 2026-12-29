package migrations

// Durable suspend §5.1. The integration catalog check independently matches
// these keys against the reboot-fenced tables plus command receipts and
// reservations. Repeated entries are separate statements in the same writer.
// I, U and D denote insert, update and delete. IU is an upsert.
var transferInitialWriters = map[string]string{
	"checkpoint_cleanup_inspections":     "I:authorizeCleanupInspection U:recordCleanupDiagnosis",
	"checkpoint_damage_fences":           "I:FenceCheckpointDamage U:AuthorizeDamageRecovery U:CompleteCheckpointDamageFence U:RecordDamageStartup U:deleteDamagedCheckpointMachine U:reserveDamageRecovery",
	"checkpoint_ordinary_cleanup_grants": "I:AuthorizeOrdinaryCleanupRepair I:AuthorizeOrdinaryResumeCleanup",
	"checkpoint_ordinary_cleanup_repairs": `
 I:RepairOrdinaryResumeCleanup U:PrepareOrdinaryCleanupRepair U:finishOrdinaryCleanupRepairs`,
	"checkpoint_ordinary_disposal_grants": "I:AuthorizeOrdinaryDisposalRepair I:AuthorizeOrdinaryResumeDisposal",
	"checkpoint_ordinary_disposal_repairs": `
 I:RepairOrdinaryResumeDisposal U:PrepareOrdinaryDisposalRepair U:finishOrdinaryDisposalRepairs`,
	"checkpoint_ordinary_recovery_grants": "I:AuthorizeOrdinaryResumeRecovery",
	"checkpoint_ordinary_recovery_repairs": `
 I:RequestOrdinaryResumeRecoveryRepair U:CompleteOrdinaryResumeRecoveryRepair
 U:PrepareOrdinaryResumeRecoveryRepair U:settleOrdinaryRecoveryRepairs`,
	"checkpoint_ordinary_repair_grants": "I:AuthorizeOrdinaryResumeRecoveryRepair",
	"checkpoint_ordinary_resume_cleanups": `
 I:CleanupOrdinaryResume U:CompleteOrdinaryResumeCleanup U:PrepareOrdinaryResumeCleanup`,
	"checkpoint_ordinary_resume_disposals": `
 I:DisposeOrdinaryResume U:CompleteOrdinaryResumeDisposal U:PrepareOrdinaryResumeDisposal`,
	"checkpoint_ordinary_resume_recoveries": `
 I:requestOrdinaryResumeRecovery U:CompleteOrdinaryResumeRecovery
 U:CompleteOrdinaryResumeRecoveryRepair U:PrepareOrdinaryResumeRecovery`,
	"checkpoint_resume_attempts": "I:admitCheckpointTransitionTx I:resumeTx U:CompleteResume",
	"checkpoint_resume_copy_releases": `
 I:CompleteOrdinaryResumeDisposal I:cancelCheckpointTransition I:completeTransitionAmbiguousDisposal
 I:completeTransitionCleanup I:completeTransitionCollect I:completeTransitionDisposal
 I:completeTransitionPredecessorDisposal I:releaseSuccessfulResumeCopy`,
	"checkpoint_resume_disposal_executions": "I:AuthorizeCheckpointResumeDisposal",
	"checkpoint_resume_disposals": `
 I:DisposeCheckpointResume U:CompleteCheckpointResumeDisposal U:PrepareCheckpointResumeDisposal`,
	"checkpoint_resume_retirement_executions": "I:AuthorizeCheckpointResumeRetirement",
	"checkpoint_resume_retirements": `
 I:RetireCheckpointResume U:CompleteCheckpointResumeRetirement U:PrepareCheckpointResumeRetirement
 U:RefuseCheckpointResumeRetirement`,
	"checkpoint_transition_attempts":         "I:admitCheckpointTransitionTx U:completeTransitionResume U:prepareTransitionResume",
	"checkpoint_transition_cancellations":    "I:cancelCheckpointTransition",
	"checkpoint_transition_execution_grants": "I:authorizeTransitionResume I:signTransitionLifecycle",
	"checkpoint_transition_lifecycle": `
 I:requestTransitionAmbiguous I:requestTransitionAmbiguousDisposal I:requestTransitionCleanup
 I:requestTransitionCollect I:requestTransitionDisposal I:requestTransitionPredecessorDisposal
 I:requestTransitionTerminalRecovery U:completeTransitionAmbiguous
 U:completeTransitionAmbiguousDisposal U:completeTransitionCleanup U:completeTransitionCollect
 U:completeTransitionDisposal U:completeTransitionPredecessorDisposal U:completeTransitionTerminal
 U:prepareTransitionAmbiguous U:prepareTransitionAmbiguousDisposal U:prepareTransitionDisposal
 U:prepareTransitionPredecessorDisposal U:prepareTransitionTerminal`,
	"checkpoint_transition_owner_observations": `
 I:requestTransitionOwnershipObservation U:completeTransitionOwnershipObservation`,
	"checkpoint_transition_preparation_acceptances": "I:AcceptCheckpointTransitionPreparation",
	"checkpoint_transition_preparations":            "I:PrepareCheckpointTransition",
	"desktop_sessions": `
 D:pruneSessionBatch I:CreateDesktop U:CompleteDesktopDiscovery U:DesktopDiscovery U:RevokeDesktop
 U:retireMachineSessions`,
	"disk_snapshots":          "I:CreateSnapshot U:CompleteSnapshot U:CompleteSnapshot U:DeleteSnapshot",
	"exec_helper_retirements": "IU:NextExecRetirement U:AckExecRetirement U:CompleteExecRetirement",
	"file_transfers": `
 D:pruneSessionBatch I:CreateFileTransfer U:AuthorizeFileTransfer U:AuthorizeFileTransfer
 U:ConsumeFileTransferTicket U:EndFileTransferAttachment U:FileTransferCleanup
 U:FileTransferDiscovery U:IssueFileTransferTicket U:ReleaseFileTransfer U:retireMachineSessions
 U:saveTransfer`,
	"machine_checkpoint_cold_recoveries": `
 I:ColdRecoverCheckpoint U:CompleteCheckpointCleanup U:CompleteCheckpointCleanup
 U:CompleteCheckpointCleanup U:CompleteCheckpointCleanup U:CompleteCheckpointCold
 U:CompleteCheckpointColdContainedRecovery U:CompleteCheckpointColdDisposal
 U:CompleteCheckpointColdLaunchRecovery U:DisposeCheckpointCold U:RecoverCheckpointColdContained
 U:RecoverCheckpointColdLaunch`,
	"machine_checkpoints": `
 I:suspendTx U:AbortCheckpointResume U:AbortCheckpointSuspend U:CancelCheckpointDiscovery
 U:CheckpointRecoveryProbe U:CheckpointRefusalProbe U:CheckpointSuspendRecoveryProbe
 U:CollectCheckpoint U:CompleteCheckpointAbort U:CompleteCheckpointCleanup
 U:CompleteCheckpointCleanup U:CompleteCheckpointCollect U:CompleteCheckpointDamageFence
 U:CompleteCheckpointDiscovery U:CompleteCheckpointResumeRetirement U:CompleteCheckpointSuspendAbort
 U:CompleteCheckpointSuspendResidueDisposal U:CompleteOrdinaryResumeCleanup U:CompleteResume
 U:CompleteSuspend U:DeleteCheckpointMachine U:FenceCheckpointDamage U:ObserveCheckpointRecovery
 U:ObserveCheckpointRefusal U:ObserveCheckpointSuspendRecovery U:ObserveCheckpointSuspendRecovery
 U:RecordCheckpointSuspendFailure U:RefreshCheckpointDiscovery U:RefuseCheckpointResumeRetirement
 U:RefuseCheckpointSuspendAbort U:RetireCheckpointResume U:admitCheckpointTransitionTx
 U:cancelCheckpointTransition U:completeTransitionCleanup U:completeTransitionCollect
 U:completeTransitionResume U:requestOrdinaryResumeRecovery U:requestTransitionAmbiguous
 U:requestTransitionCleanup U:requestTransitionCollect U:requestTransitionTerminalRecovery U:resumeTx`,
	"machine_command_receipts": "I:AckCommand I:AuthorizeCheckpointCold I:AuthorizeResume I:applyDamageStartup I:authorizeTransitionResume",
	"machine_deletions":        "I:Delete U:CompleteDelete",
	"machine_exec_jobs": `
 I:AdmitExecJob U:AuthorizeExecJob U:CancelExecJob U:CancelExecJob U:PurgeExecJobPrivate
 U:ReportExecJob U:ReportExecJob U:ReportExecJob U:endExecJobs`,
	"machine_execs": "D:CompleteExecRetirement I:admitExec U:CompleteExec U:PurgeExecPrivate",
	"machine_files": "I:AdmitFile U:CompleteFile U:PurgeFilePrivate",
	"machine_incarnations": `
 I:ColdRecoverCheckpoint I:RestoreSnapshot I:Start I:admitCheckpointTransitionTx I:applyDamageStartup I:createOnce
 I:restorePublicationOnce I:resumeTx U:RestoreSnapshot U:Start U:cancelCheckpointTransition
 U:createOnce U:restorePublicationOnce`,
	"machine_reservations": `
 I:RestoreSnapshot I:createOnce I:restorePublicationOnce U:ColdRecoverCheckpoint
 U:CompleteCheckpointAbort U:CompleteCheckpointCleanup U:CompleteCheckpointCleanup
 U:CompleteCheckpointCleanup U:CompleteCheckpointCleanup U:CompleteCheckpointColdContainedRecovery
 U:CompleteCheckpointColdDisposal U:CompleteCheckpointColdLaunchRecovery
 U:CompleteCheckpointDamageFence U:CompleteCheckpointResumeRetirement U:CompleteDelete
 U:CompleteOrdinaryResumeCleanup U:CompletePublicationRestoreAbort U:CompleteRebootCollection
 U:CompleteRebootRetirement U:CompleteStop U:CompleteSuspend U:ObserveRuntime U:Start
 U:admitCheckpointTransitionTx U:cancelCheckpointTransition U:completeTransitionAmbiguousDisposal
 U:completeTransitionCleanup U:completeTransitionDisposal U:reserveDamageRecovery U:resumeTx`,
	"machine_stops": "I:Delete I:Stop U:CompleteStop",
	"machines": `
 I:RestoreSnapshot I:createOnce I:restorePublicationOnce U:AdmitRebootRetirement
 U:CancelCheckpointDiscovery U:ColdRecoverCheckpoint U:CompleteCheckpointAbort
 U:CompleteCheckpointCleanup U:CompleteCheckpointCleanup U:CompleteCheckpointCleanup
 U:CompleteCheckpointCleanup U:CompleteCheckpointCold U:CompleteCheckpointColdContainedRecovery
 U:CompleteCheckpointColdDisposal U:CompleteCheckpointColdLaunchRecovery
 U:CompleteCheckpointDamageFence U:CompleteCheckpointResumeRetirement
 U:CompleteCheckpointSuspendAbort U:CompleteDelete U:CompleteOrdinaryResumeCleanup
 U:CompletePublicationRestoreAbort U:CompleteRebootRetirement U:CompleteResume U:CompleteSuspend
 U:Delete U:DeleteCheckpointMachine U:ObserveCheckpointRecovery U:ObserveCheckpointRefusal
 U:ObserveCheckpointSuspendRecovery U:ObserveRuntime U:RefuseCheckpointSuspendAbort U:Start U:Stop
 U:admitCheckpointTransitionTx U:applyDamageStartup U:cancelCheckpointTransition U:completeTransitionAmbiguous
 U:completeTransitionCleanup U:completeTransitionResume U:completeTransitionTerminal
 U:deleteDamagedCheckpointMachine U:requestTransitionCleanup U:resumeTx U:suspendTx`,
	"preview_routes": `
 D:pruneSessionBatch I:createPreviewRoute U:finishPreviewDiscovery U:issuePreviewDiscovery U:revokePreview
 U:retireMachineSessions`,
	"publication_restore_aborts": `
 I:requestPublicationRestoreAbort U:CompletePublicationRestoreAbort U:DrainPublicationRestoreAbort
 U:supersedePublicationRestoreAbort`,
	"publication_restore_references": `
 I:restorePublicationOnce U:CompleteDelete U:CompletePublicationRestoreAbort U:ObserveRuntime`,
	"snapshot_operations": "I:insertSnapshotOperation U:CompleteSnapshot",
	"snapshot_publication_cancellations": `
 I:requestPublicationCancellation U:CompletePublicationCancellationRelease U:CompletePublicationDrain`,
	"snapshot_publication_collection_assignments": "I:ReassignPublicationCollection I:TombstonePublication",
	"snapshot_publication_collection_runs": `
 IU:recordCollectionHandout U:ReportPublicationCollectionProgress U:completeCollectionRun`,
	"snapshot_publication_dispatch": "I:dispatchPublication U:CompletePublication U:CompletePublicationRelease",
	"snapshot_publication_reservations": `
 I:CreatePublicationWithFormat U:CancelPublication U:CompletePublicationCancellationRelease
 U:CompletePublicationCollection U:CompletePublicationRelease`,
	"snapshot_publication_tombstones": `
 I:TombstonePublication U:CompletePublicationCollection U:ReassignPublicationCollection
 U:handOutPublicationCollection U:handOutPublicationCollection U:revokePublicationTombstone`,
	"snapshot_publications": `
 I:CreatePublicationWithFormat U:CancelPublication U:CompletePublication
 U:CompletePublicationCancellationRelease U:CompletePublicationRelease U:dispatchPublication
 U:requestPublicationCancellation`,
	"snapshot_reservations":       "I:CreateSnapshot U:CompleteSnapshot",
	"snapshot_restore_references": "I:RestoreSnapshot U:CompleteDelete U:ObserveRuntime",
	"snapshot_transfer_references": `
 I:CreatePublicationWithFormat U:CancelPublication U:CompletePublicationCancellationRelease
 U:CompletePublicationRelease`,
	"terminal_sessions": `
 D:pruneSessionBatch I:CreateTerminal U:BindTerminalEpoch U:CloseTerminal U:RecordTerminalInput
 U:RecordTerminalPhase U:ReleaseTerminalAttachment U:RenewTerminalAttachment U:consumeTerminalTicket
 U:retireMachineSessions`,
}
