package localhelper

// Generated method set: every manager interface that a runtime route asserts.
// Regenerate the stubs when a route asserts a new interface; the compile-time
// assertions below fail until it is implemented.

import (
	"context"
	"errors"
	"net"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestdesktop"
	"github.com/shapehost/shapebox/internal/guestexec"
	"github.com/shapehost/shapebox/internal/guestexecjob"
	"github.com/shapehost/shapebox/internal/guestfile"
	"github.com/shapehost/shapebox/internal/guestfilestream"
	"github.com/shapehost/shapebox/internal/guestpreview"
	"github.com/shapehost/shapebox/internal/guestpty"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/runtimeprofile"
)

// fuzzRuntime implements every optional manager interface the helper's
// runtime routes assert, so each route reaches its body decoder. Every method
// records its name and fails; FuzzHelperRoutes checks which ones were reached.
type fuzzRuntime struct{ calls []string }

var errFuzzRuntime = errors.New("fuzz runtime refuses every call")

func (f *fuzzRuntime) reached(name string) { f.calls = append(f.calls, name) }

var _ persistentRuntime = (*fuzzRuntime)(nil)
var _ checkpointColdContainedRecoverer = (*fuzzRuntime)(nil)
var _ runtimeSuspendRecoveryObserver = (*fuzzRuntime)(nil)
var _ runtimeCheckpointDamageObserver = (*fuzzRuntime)(nil)
var _ runtimeCheckpointDamageFencer = (*fuzzRuntime)(nil)
var _ runtimeSuspendAborter = (*fuzzRuntime)(nil)
var _ runtimeSuspendResidueDisposer = (*fuzzRuntime)(nil)
var _ checkpointColdDisposer = (*fuzzRuntime)(nil)
var _ checkpointColdLaunchRecoverer = (*fuzzRuntime)(nil)
var _ checkpointColdRuntime = (*fuzzRuntime)(nil)
var _ checkpointResumeDisposer = (*fuzzRuntime)(nil)
var _ checkpointResumeRetirer = (*fuzzRuntime)(nil)
var _ checkpointTransitionAmbiguousDisposalManager = (*fuzzRuntime)(nil)
var _ checkpointTransitionAmbiguousManager = (*fuzzRuntime)(nil)
var _ checkpointTransitionDisposalManager = (*fuzzRuntime)(nil)
var _ checkpointTransitionPredecessorDisposalManager = (*fuzzRuntime)(nil)
var _ checkpointTransitionTerminalManager = (*fuzzRuntime)(nil)
var _ desktopExecutor = (*fuzzRuntime)(nil)
var _ fileStreamExecutor = (*fuzzRuntime)(nil)
var _ fileStreamWarmExecutor = (*fuzzRuntime)(nil)
var _ guestExecRetirer = (*fuzzRuntime)(nil)
var _ guestExecutor = (*fuzzRuntime)(nil)
var _ guestFiler = (*fuzzRuntime)(nil)
var _ guestJobExecutor = (*fuzzRuntime)(nil)
var _ guestPTYDiscoverer = (*fuzzRuntime)(nil)
var _ guestPTYExecutor = (*fuzzRuntime)(nil)
var _ ordinaryResumeCleaner = (*fuzzRuntime)(nil)
var _ ordinaryResumeDisposer = (*fuzzRuntime)(nil)
var _ ordinaryResumeRecoverer = (*fuzzRuntime)(nil)
var _ ordinaryResumeRecoveryRepairer = (*fuzzRuntime)(nil)
var _ previewExecutor = (*fuzzRuntime)(nil)
var _ profiledRuntime = (*fuzzRuntime)(nil)
var _ qualificationProvenanceRuntime = (*fuzzRuntime)(nil)
var _ retainedPeerManager = (*fuzzRuntime)(nil)
var _ runtimeCheckpointCollector = (*fuzzRuntime)(nil)
var _ runtimeCheckpointPrelaunch = (*fuzzRuntime)(nil)
var _ runtimeCheckpointRecoveryObserver = (*fuzzRuntime)(nil)
var _ runtimeCheckpointer = (*fuzzRuntime)(nil)
var _ runtimeDeleter = (*fuzzRuntime)(nil)
var _ runtimeHistoricalCheckpointCollector = (*fuzzRuntime)(nil)
var _ runtimePublicationAborter = (*fuzzRuntime)(nil)
var _ runtimePublicationImporter = (*fuzzRuntime)(nil)
var _ runtimeSnapshotExporter = (*fuzzRuntime)(nil)
var _ runtimeSnapshotter = (*fuzzRuntime)(nil)
var _ suspendedRuntimeLookup = (*fuzzRuntime)(nil)
var _ transitionCleanupManager = (*fuzzRuntime)(nil)
var _ transitionCollectManager = (*fuzzRuntime)(nil)
var _ transitionEvidenceRuntime = (*fuzzRuntime)(nil)
var _ transitionOwnershipObserver = (*fuzzRuntime)(nil)
var _ transitionResumeManager = (*fuzzRuntime)(nil)

func (f *fuzzRuntime) AbortCheckpointReceipt(context.Context, hostruntime.CheckpointAbortCommand) (r0 hostruntime.ExecutedReceipt[hostruntime.CheckpointAbortResult], r1 error) {
	f.reached("AbortCheckpointReceipt")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) AbortPublicationRestore(context.Context, hostruntime.PublicationImportAbort) (r0 hostruntime.PublicationImportAbortReceipt, r1 error) {
	f.reached("AbortPublicationRestore")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) AcceptQualificationProvenance(context.Context, hostruntime.QualificationProvenanceAcceptance, executiongrant.Grant, string) (r0 hostruntime.AcceptedQualificationProvenance, r1 error) {
	f.reached("AcceptQualificationProvenance")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) AcquireSnapshotExportChunk(context.Context, hostruntime.ExportCommand, string, int64) (r0 *hostruntime.ExportChunk, r1 error) {
	f.reached("AcquireSnapshotExportChunk")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) AssembleTransitionEvidence(context.Context, hostruntime.TransitionEvidenceRequest, string, hostruntime.PolicyObserver) (r0 hostruntime.CheckpointTransitionEvidence, r1 error) {
	f.reached("AssembleTransitionEvidence")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) BeginPublicationRestore(context.Context, hostruntime.PublicationRestoreSpec) (r0 hostruntime.PublicationImportStatus, r1 error) {
	f.reached("BeginPublicationRestore")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) BeginSnapshotExport(context.Context, hostruntime.ExportCommand) (r0 hostruntime.ExportStatus, r1 error) {
	f.reached("BeginSnapshotExport")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) CleanupCheckpoint(context.Context, hostruntime.CheckpointCleanupCommand) (r0 hostruntime.CheckpointCleanupResult, r1 error) {
	f.reached("CleanupCheckpoint")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) CleanupTransitionCheckpoint(context.Context, hostruntime.TransitionCleanupCommand) (r0 hostruntime.TransitionCleanupResult, r1 error) {
	f.reached("CleanupTransitionCheckpoint")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) ColdRecoverCheckpointReceipt(context.Context, hostruntime.CheckpointColdRecoveryCommand) (r0 hostruntime.ExecutedReceipt[hostruntime.CheckpointColdRecoveryResult], r1 error) {
	f.reached("ColdRecoverCheckpointReceipt")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) CollectCheckpoint(context.Context, hostruntime.CheckpointCollectCommand) (r0 hostruntime.CheckpointCollectResult, r1 error) {
	f.reached("CollectCheckpoint")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) CollectTransitionCheckpoint(context.Context, hostruntime.TransitionCollectCommand) (r0 hostruntime.TransitionCollectResult, r1 error) {
	f.reached("CollectTransitionCheckpoint")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) Delete(context.Context, string, string, string) (r0 hostruntime.DeleteReceipt, r1 error) {
	f.reached("Delete")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) DeleteRetainedStopped(context.Context, string, string, string) (r0 hostruntime.DeleteReceipt, r1 error) {
	f.reached("DeleteRetainedStopped")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) DesktopDiscover(context.Context, guestdesktop.Discovery, executiongrant.Grant, string) (r0 guestdesktop.DiscoveryResult, r1 error) {
	f.reached("DesktopDiscover")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) DesktopOpen(context.Context, guestdesktop.Open, executiongrant.Grant, string) (r0 net.Conn, r1 error) {
	f.reached("DesktopOpen")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) DesktopRenew(context.Context, guestdesktop.Renew, executiongrant.Grant, string) (r0 error) {
	f.reached("DesktopRenew")
	r0 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) DiscoverCheckpoint(context.Context, hostruntime.CheckpointDiscovery) (r0 hostruntime.CheckpointDiscoveryResult, r1 error) {
	f.reached("DiscoverCheckpoint")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) DiscoverPTY(context.Context, guestpty.Discovery, executiongrant.Grant, string) (r0 guestpty.DiscoveryResult, r1 error) {
	f.reached("DiscoverPTY")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) DisposeCheckpointColdReceipt(context.Context, hostruntime.CheckpointColdDisposalCommand) (r0 hostruntime.ExecutedReceipt[hostruntime.CheckpointColdDisposalResult], r1 error) {
	f.reached("DisposeCheckpointColdReceipt")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) DisposeCheckpointResume(context.Context, hostruntime.CheckpointResumeDisposalExecution) (r0 hostruntime.CheckpointResumeDisposalResult, r1 error) {
	f.reached("DisposeCheckpointResume")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) DisposeTransitionAmbiguousCopy(context.Context, hostruntime.TransitionAmbiguousDisposalExecution) (r0 hostruntime.TransitionAmbiguousDisposalResult, r1 error) {
	f.reached("DisposeTransitionAmbiguousCopy")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) DisposeTransitionCopy(context.Context, hostruntime.TransitionDisposalExecution) (r0 hostruntime.TransitionDisposalResult, r1 error) {
	f.reached("DisposeTransitionCopy")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) DisposeTransitionPredecessorCopy(context.Context, hostruntime.TransitionPredecessorDisposalExecution) (r0 hostruntime.TransitionPredecessorDisposalResult, r1 error) {
	f.reached("DisposeTransitionPredecessorCopy")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) Exec(context.Context, guestexec.Command, executiongrant.Grant, string) (r0 guestexec.Result, r1 error) {
	f.reached("Exec")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) ExecJob(context.Context, string, guestexecjob.Command, executiongrant.Grant, string) (r0 guestexecjob.Observation, r1 error) {
	f.reached("ExecJob")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) ExecuteOrdinaryResumeCleanup(context.Context, hostruntime.OrdinaryResumeCleanupExecution) (r0 hostruntime.OrdinaryResumeCleanupResult, r1 error) {
	f.reached("ExecuteOrdinaryResumeCleanup")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) ExecuteOrdinaryResumeDisposal(context.Context, hostruntime.OrdinaryResumeDisposalExecution) (r0 hostruntime.OrdinaryResumeDisposalResult, r1 error) {
	f.reached("ExecuteOrdinaryResumeDisposal")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) ExecuteOrdinaryResumeRecovery(context.Context, hostruntime.OrdinaryResumeRecoveryExecution) (r0 hostruntime.OrdinaryResumeRecoveryResult, r1 error) {
	f.reached("ExecuteOrdinaryResumeRecovery")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) ExecuteOrdinaryResumeRecoveryRepair(context.Context, hostruntime.OrdinaryResumeRecoveryRepairExecution) (r0 hostruntime.OrdinaryResumeRecoveryRepairResult, r1 error) {
	f.reached("ExecuteOrdinaryResumeRecoveryRepair")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) ExecuteTransitionAmbiguous(context.Context, hostruntime.TransitionAmbiguousExecution) (r0 hostruntime.TransitionAmbiguousResult, r1 error) {
	f.reached("ExecuteTransitionAmbiguous")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) ExecuteTransitionResume(context.Context, hostruntime.TransitionExecutionAuthorization) (r0 hostruntime.TransitionResumeResult, r1 error) {
	f.reached("ExecuteTransitionResume")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) ExecuteTransitionTerminal(context.Context, hostruntime.TransitionTerminalExecution) (r0 hostruntime.TransitionTerminalResult, r1 error) {
	f.reached("ExecuteTransitionTerminal")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) File(context.Context, guestfile.Command, executiongrant.Grant, string) (r0 guestfile.Result, r1 error) {
	f.reached("File")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) FileStreamControl(context.Context, string, guestfilestream.Command, *guestfilestream.Descriptor, executiongrant.Grant, string) (r0 guestfilestream.Status, r1 error) {
	f.reached("FileStreamControl")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) FileStreamDiscover(context.Context, guestfilestream.Discovery, executiongrant.Grant, string) (r0 guestfilestream.DiscoveryResult, r1 error) {
	f.reached("FileStreamDiscover")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) FileStreamOpen(context.Context, string, guestfilestream.Command, guestfilestream.Descriptor, executiongrant.Grant, string) (r0 net.Conn, r1 error) {
	f.reached("FileStreamOpen")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) FileStreamRenew(context.Context, string, guestfilestream.Command, guestfilestream.Descriptor, executiongrant.Grant, string) (r0 error) {
	f.reached("FileStreamRenew")
	r0 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) FileStreamWarmCleanup(context.Context, string, guestfilestream.WarmCleanup, executiongrant.Grant, string) (r0 guestfilestream.Status, r1 error) {
	f.reached("FileStreamWarmCleanup")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) Inspect(context.Context, string) (r0 hostruntime.PersistentStatus, r1 error) {
	f.reached("Inspect")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) LookupCheckpointAbort(context.Context, hostruntime.CheckpointAbortCommand) (r0 hostruntime.CheckpointAbortResult, r1 bool, r2 error) {
	f.reached("LookupCheckpointAbort")
	r2 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) LookupCheckpointCleanup(context.Context, hostruntime.CheckpointCleanupCommand) (r0 hostruntime.CheckpointCleanupResult, r1 bool, r2 error) {
	f.reached("LookupCheckpointCleanup")
	r2 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) LookupCheckpointColdContainedRecovery(context.Context, hostruntime.CheckpointColdContainedRecoveryCommand) (r0 hostruntime.CheckpointColdContainedRecoveryResult, r1 bool, r2 error) {
	f.reached("LookupCheckpointColdContainedRecovery")
	r2 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) LookupCheckpointColdDisposal(context.Context, hostruntime.CheckpointColdDisposalCommand) (r0 hostruntime.CheckpointColdDisposalResult, r1 bool, r2 error) {
	f.reached("LookupCheckpointColdDisposal")
	r2 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) LookupCheckpointColdLaunchRecovery(context.Context, hostruntime.CheckpointColdLaunchRecoveryCommand) (r0 hostruntime.CheckpointColdLaunchRecoveryResult, r1 bool, r2 error) {
	f.reached("LookupCheckpointColdLaunchRecovery")
	r2 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) LookupCheckpointColdRecovery(context.Context, hostruntime.CheckpointColdRecoveryCommand) (r0 hostruntime.CheckpointColdRecoveryResult, r1 bool, r2 error) {
	f.reached("LookupCheckpointColdRecovery")
	r2 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) LookupCheckpointCollect(context.Context, hostruntime.CheckpointCollectCommand) (r0 hostruntime.CheckpointCollectResult, r1 bool, r2 error) {
	f.reached("LookupCheckpointCollect")
	r2 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) LookupCheckpointResumeDisposal(context.Context, hostruntime.CheckpointResumeDisposalCommand) (r0 hostruntime.CheckpointResumeDisposalResult, r1 bool, r2 error) {
	f.reached("LookupCheckpointResumeDisposal")
	r2 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) LookupCheckpointResumeRetirement(context.Context, hostruntime.CheckpointResumeRetirementCommand) (r0 hostruntime.CheckpointResumeRetirementResult, r1 bool, r2 error) {
	f.reached("LookupCheckpointResumeRetirement")
	r2 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) LookupOrdinaryResumeCleanup(context.Context, hostruntime.OrdinaryResumeCleanupCommand) (r0 hostruntime.OrdinaryResumeCleanupResult, r1 bool, r2 error) {
	f.reached("LookupOrdinaryResumeCleanup")
	r2 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) LookupOrdinaryResumeDisposal(context.Context, hostruntime.OrdinaryResumeDisposalCommand) (r0 hostruntime.OrdinaryResumeDisposalResult, r1 bool, r2 error) {
	f.reached("LookupOrdinaryResumeDisposal")
	r2 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) LookupOrdinaryResumeRecovery(context.Context, hostruntime.OrdinaryResumeRecoveryCommand) (r0 hostruntime.OrdinaryResumeRecoveryResult, r1 bool, r2 error) {
	f.reached("LookupOrdinaryResumeRecovery")
	r2 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) LookupOrdinaryResumeRecoveryRepair(context.Context, hostruntime.OrdinaryResumeRecoveryRepairCommand) (r0 hostruntime.OrdinaryResumeRecoveryRepairResult, r1 bool, r2 error) {
	f.reached("LookupOrdinaryResumeRecoveryRepair")
	r2 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) LookupPublicationRestore(context.Context, hostruntime.PublicationRestoreSpec) (r0 hostruntime.PublicationImportStatus, r1 bool, r2 error) {
	f.reached("LookupPublicationRestore")
	r2 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) LookupPublicationRestoreAbort(context.Context, hostruntime.PublicationImportAbort) (r0 hostruntime.PublicationImportAbortReceipt, r1 bool, r2 error) {
	f.reached("LookupPublicationRestoreAbort")
	r2 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) LookupQualificationProvenance(context.Context, string) (r0 hostruntime.QualificationProvenance, r1 error) {
	f.reached("LookupQualificationProvenance")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) LookupResume(context.Context, hostruntime.ResumeCommand) (r0 hostruntime.ResumeResult, r1 bool, r2 error) {
	f.reached("LookupResume")
	r2 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) LookupRetainedStopped(context.Context, string, string) (r0 hostruntime.PersistentStatus, r1 error) {
	f.reached("LookupRetainedStopped")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) LookupSnapshotExport(context.Context, hostruntime.ExportCommand) (r0 hostruntime.ExportStatus, r1 bool, r2 error) {
	f.reached("LookupSnapshotExport")
	r2 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) LookupSuspend(context.Context, hostruntime.SuspendCommand) (r0 hostruntime.SuspendResult, r1 bool, r2 error) {
	f.reached("LookupSuspend")
	r2 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) LookupSuspended(context.Context, string) (r0 hostruntime.SuspendedRuntime, r1 error) {
	f.reached("LookupSuspended")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) LookupTransitionAmbiguous(context.Context, hostruntime.TransitionAmbiguousCommand) (r0 hostruntime.TransitionAmbiguousResult, r1 bool, r2 error) {
	f.reached("LookupTransitionAmbiguous")
	r2 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) LookupTransitionAmbiguousDisposal(context.Context, hostruntime.TransitionAmbiguousDisposalCommand) (r0 hostruntime.TransitionAmbiguousDisposalResult, r1 bool, r2 error) {
	f.reached("LookupTransitionAmbiguousDisposal")
	r2 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) LookupTransitionCheckpointCleanup(context.Context, hostruntime.TransitionCleanupCommand) (r0 hostruntime.TransitionCleanupResult, r1 bool, r2 error) {
	f.reached("LookupTransitionCheckpointCleanup")
	r2 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) LookupTransitionCheckpointCollect(context.Context, hostruntime.TransitionCollectCommand) (r0 hostruntime.TransitionCollectResult, r1 bool, r2 error) {
	f.reached("LookupTransitionCheckpointCollect")
	r2 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) LookupTransitionDisposal(context.Context, hostruntime.TransitionDisposalCommand) (r0 hostruntime.TransitionDisposalResult, r1 bool, r2 error) {
	f.reached("LookupTransitionDisposal")
	r2 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) LookupTransitionPredecessorDisposal(context.Context, hostruntime.TransitionPredecessorDisposalCommand) (r0 hostruntime.TransitionPredecessorDisposalResult, r1 bool, r2 error) {
	f.reached("LookupTransitionPredecessorDisposal")
	r2 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) LookupTransitionResume(context.Context, hostruntime.TransitionResumeCommand, string) (r0 hostruntime.TransitionResumeResult, r1 bool, r2 error) {
	f.reached("LookupTransitionResume")
	r2 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) LookupTransitionTerminal(context.Context, hostruntime.TransitionTerminalCommand) (r0 hostruntime.TransitionTerminalResult, r1 bool, r2 error) {
	f.reached("LookupTransitionTerminal")
	r2 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) ObserveTransitionOwnership(context.Context, hostruntime.TransitionOwnershipObservationRequest, string) (r0 hostruntime.TransitionOwnershipObservationResult, r1 error) {
	f.reached("ObserveTransitionOwnership")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) PTY(context.Context, guestpty.Request, executiongrant.Grant, string) (r0 guestpty.Result, r1 error) {
	f.reached("PTY")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) PrepareCheckpointResumeDisposal(context.Context, hostruntime.CheckpointResumeDisposalPreparationRequest) (r0 hostruntime.CheckpointResumeDisposalPreparation, r1 error) {
	f.reached("PrepareCheckpointResumeDisposal")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) PrepareCheckpointResumeRetirement(context.Context, hostruntime.CheckpointResumeRetirementPreparationRequest) (r0 hostruntime.CheckpointResumeRetirementPreparation, r1 error) {
	f.reached("PrepareCheckpointResumeRetirement")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) PrepareOrdinaryResumeCleanup(context.Context, hostruntime.OrdinaryResumeCleanupPreparationRequest) (r0 hostruntime.OrdinaryResumeCleanupPreparation, r1 error) {
	f.reached("PrepareOrdinaryResumeCleanup")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) PrepareOrdinaryResumeDisposal(context.Context, hostruntime.OrdinaryResumeDisposalPreparationRequest) (r0 hostruntime.OrdinaryResumeDisposalPreparation, r1 error) {
	f.reached("PrepareOrdinaryResumeDisposal")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) PrepareOrdinaryResumeRecovery(context.Context, hostruntime.OrdinaryResumeRecoveryPreparationRequest, string) (r0 hostruntime.OrdinaryResumeRecoveryPreparation, r1 error) {
	f.reached("PrepareOrdinaryResumeRecovery")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) PrepareOrdinaryResumeRecoveryRepair(context.Context, hostruntime.OrdinaryResumeRecoveryRepairPreparationRequest, string) (r0 hostruntime.OrdinaryResumeRecoveryRepairPreparation, r1 error) {
	f.reached("PrepareOrdinaryResumeRecoveryRepair")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) PrepareTransitionAmbiguous(context.Context, hostruntime.TransitionAmbiguousPreparationRequest, string) (r0 hostruntime.TransitionAmbiguousPreparation, r1 error) {
	f.reached("PrepareTransitionAmbiguous")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) PrepareTransitionAmbiguousDisposal(context.Context, hostruntime.TransitionAmbiguousDisposalPreparationRequest, string) (r0 hostruntime.TransitionAmbiguousDisposalPreparation, r1 error) {
	f.reached("PrepareTransitionAmbiguousDisposal")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) PrepareTransitionDisposal(context.Context, hostruntime.TransitionDisposalPreparationRequest) (r0 hostruntime.TransitionDisposalPreparation, r1 error) {
	f.reached("PrepareTransitionDisposal")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) PrepareTransitionPredecessorDisposal(context.Context, hostruntime.TransitionPredecessorDisposalPreparationRequest) (r0 hostruntime.TransitionPredecessorDisposalPreparation, r1 error) {
	f.reached("PrepareTransitionPredecessorDisposal")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) PrepareTransitionResume(context.Context, hostruntime.TransitionResumePreparationRequest, string, hostruntime.PolicyObserver) (r0 hostruntime.TransitionResumePreparation, r1 error) {
	f.reached("PrepareTransitionResume")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) PrepareTransitionTerminal(context.Context, hostruntime.TransitionTerminalPreparationRequest, string) (r0 hostruntime.TransitionTerminalPreparation, r1 error) {
	f.reached("PrepareTransitionTerminal")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) PreviewDiscover(context.Context, guestpreview.Discovery, executiongrant.Grant, string) (r0 guestpreview.DiscoveryResult, r1 error) {
	f.reached("PreviewDiscover")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) PreviewOpen(context.Context, guestpreview.Open, executiongrant.Grant, string) (r0 net.Conn, r1 error) {
	f.reached("PreviewOpen")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) PreviewRenew(context.Context, guestpreview.Renew, executiongrant.Grant, string) (r0 error) {
	f.reached("PreviewRenew")
	r0 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) ProbeCheckpointRecovery(context.Context, hostruntime.CheckpointRecoveryProbe) (r0 hostruntime.CheckpointRecoveryProbeResult, r1 error) {
	f.reached("ProbeCheckpointRecovery")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) ProbeCheckpointDamage(context.Context, hostruntime.CheckpointDamageProbe) (r0 hostruntime.CheckpointDamageObservation, r1 error) {
	f.reached("ProbeCheckpointDamage")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) FenceCheckpointDamageReceipt(context.Context, hostruntime.CheckpointDamageFenceCommand) (r0 hostruntime.ExecutedReceipt[hostruntime.CheckpointDamageFenceResult], r1 error) {
	f.reached("FenceCheckpointDamageReceipt")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) LookupCheckpointDamageFence(context.Context, hostruntime.CheckpointDamageFenceCommand) (r0 hostruntime.CheckpointDamageFenceResult, r1 bool, r2 error) {
	f.reached("LookupCheckpointDamageFence")
	r2 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) AbortSuspendReceipt(context.Context, hostruntime.SuspendAbortCommand) (r0 hostruntime.ExecutedReceipt[hostruntime.SuspendAbortResult], r1 error) {
	f.reached("AbortSuspendReceipt")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) DisposeSuspendResidueReceipt(context.Context, hostruntime.SuspendResidueDisposalCommand) (r0 hostruntime.ExecutedReceipt[hostruntime.SuspendResidueDisposalResult], r1 error) {
	f.reached("DisposeSuspendResidueReceipt")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) LookupSuspendResidueDisposal(context.Context, hostruntime.SuspendResidueDisposalCommand) (r0 hostruntime.SuspendResidueDisposalResult, r1 bool, r2 bool, r3 error) {
	f.reached("LookupSuspendResidueDisposal")
	r3 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) LookupSuspendAbort(context.Context, hostruntime.SuspendAbortCommand) (r0 hostruntime.SuspendAbortResult, r1 bool, r2 bool, r3 error) {
	f.reached("LookupSuspendAbort")
	r3 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) ProbeSuspendRecovery(context.Context, hostruntime.SuspendRecoveryProbe) (r0 hostruntime.SuspendRecoveryObservation, r1 error) {
	f.reached("ProbeSuspendRecovery")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) ProbeCheckpointResumeRefusal(context.Context, hostruntime.CheckpointResumeRefusalProbe) (r0 hostruntime.CheckpointResumeRefusalResult, r1 error) {
	f.reached("ProbeCheckpointResumeRefusal")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) RecoverCheckpointColdContainedReceipt(context.Context, hostruntime.CheckpointColdContainedRecoveryCommand) (r0 hostruntime.ExecutedReceipt[hostruntime.CheckpointColdContainedRecoveryResult], r1 error) {
	f.reached("RecoverCheckpointColdContainedReceipt")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) RecoverCheckpointColdLaunchReceipt(context.Context, hostruntime.CheckpointColdLaunchRecoveryCommand) (r0 hostruntime.ExecutedReceipt[hostruntime.CheckpointColdLaunchRecoveryResult], r1 error) {
	f.reached("RecoverCheckpointColdLaunchReceipt")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) ReleaseSnapshotExport(context.Context, hostruntime.ExportCommand, hostruntime.ExportDecision) (r0 hostruntime.ExportStatus, r1 error) {
	f.reached("ReleaseSnapshotExport")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) RestartProfile(context.Context, hostruntime.RestartSpec, string, *runtimeprofile.Shape) (r0 hostruntime.PersistentStatus, r1 error) {
	f.reached("RestartProfile")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) Resume(context.Context, hostruntime.ResumeCommand) (r0 hostruntime.ResumeResult, r1 error) {
	f.reached("Resume")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) RetireCheckpointResume(context.Context, hostruntime.CheckpointResumeRetirementExecution) (r0 hostruntime.CheckpointResumeRetirementResult, r1 error) {
	f.reached("RetireCheckpointResume")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) RetireExec(context.Context, guestexec.RetirementCommand, executiongrant.Grant, string) (r0 guestexec.RetirementReceipt, r1 error) {
	f.reached("RetireExec")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) SealPublicationRestore(context.Context, hostruntime.PublicationRestoreSpec) (r0 hostruntime.PublicationImportStatus, r1 error) {
	f.reached("SealPublicationRestore")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) Snapshot(context.Context, hostruntime.SnapshotCommand) (r0 hostruntime.SnapshotResult, r1 error) {
	f.reached("Snapshot")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) Start(context.Context, string, string) (r0 hostruntime.PersistentStatus, r1 error) {
	f.reached("Start")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) StartProfile(context.Context, string, string, string, *runtimeprofile.Shape) (r0 hostruntime.PersistentStatus, r1 error) {
	f.reached("StartProfile")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) StartPublicationRestore(context.Context, hostruntime.PublicationRestoreSpec) (r0 hostruntime.PersistentStatus, r1 error) {
	f.reached("StartPublicationRestore")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) Stop(context.Context, string) (r0 hostruntime.PersistentStatus, r1 error) {
	f.reached("Stop")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) Suspend(context.Context, hostruntime.SuspendCommand) (r0 hostruntime.SuspendResult, r1 error) {
	f.reached("Suspend")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) WritePublicationRestoreChunk(context.Context, hostruntime.PublicationRestoreSpec, string, int64, []byte) (r0 error) {
	f.reached("WritePublicationRestoreChunk")
	r0 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) StopAuthorized(context.Context, string, string, string) (r0 hostruntime.PersistentStatus, r1 error) {
	f.reached("StopAuthorized")
	r1 = errFuzzRuntime
	return
}

// Methods the routes assert through anonymous interfaces.
func (f *fuzzRuntime) LookupSnapshot(context.Context, hostruntime.SnapshotCommand) (r0 hostruntime.SnapshotResult, r1 bool, r2 error) {
	f.reached("LookupSnapshot")
	r2 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) RestoreSnapshot(context.Context, hostruntime.SnapshotRestoreSpec) (r0 hostruntime.PersistentStatus, r1 error) {
	f.reached("RestoreSnapshot")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) Restart(context.Context, hostruntime.RestartSpec) (r0 hostruntime.PersistentStatus, r1 error) {
	f.reached("Restart")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) PrepareCheckpointResumeRetirementWithProvenance(context.Context, hostruntime.CheckpointResumeRetirementPreparationRequest, string, hostruntime.PolicyObserver) (r0 hostruntime.CheckpointResumeRetirementPreparation, r1 error) {
	f.reached("PrepareCheckpointResumeRetirementWithProvenance")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) InspectOrdinaryResumeCleanup(context.Context, hostruntime.OrdinaryResumeCleanupCommand) (r0 hostruntime.OrdinaryResumeCleanupProgress, r1 error) {
	f.reached("InspectOrdinaryResumeCleanup")
	r1 = errFuzzRuntime
	return
}
func (f *fuzzRuntime) InspectOrdinaryResumeDisposal(context.Context, hostruntime.OrdinaryResumeDisposalCommand) (r0 hostruntime.OrdinaryResumeDisposalProgress, r1 error) {
	f.reached("InspectOrdinaryResumeDisposal")
	r1 = errFuzzRuntime
	return
}

var _ runtimeDamageStopper = (*fuzzRuntime)(nil)

func (f *fuzzRuntime) StopCheckpointDamageRuntime(context.Context, hostruntime.CheckpointDamageRecoveryResult, string, executiongrant.Grant, func() (string, string)) (hostruntime.PersistentStatus, error) {
	f.reached("StopCheckpointDamageRuntime")
	return hostruntime.PersistentStatus{}, errFuzzRuntime
}

func (f *fuzzRuntime) LookupDamageStartup(context.Context, hostruntime.DamageStartupRef) (hostruntime.CheckpointDamageRecoveryResult, error) {
	f.reached("LookupDamageStartup")
	return hostruntime.CheckpointDamageRecoveryResult{}, errFuzzRuntime
}
func (f *fuzzRuntime) ManageDamageStartup(context.Context, hostruntime.CheckpointDamageRecoveryResult) (hostruntime.PersistentStatus, error) {
	f.reached("ManageDamageStartup")
	return hostruntime.PersistentStatus{}, errFuzzRuntime
}
