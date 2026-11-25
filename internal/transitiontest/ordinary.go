package transitiontest

import (
	"strings"
	"time"

	"github.com/ccycv/agents-cloud/internal/hostruntime"
)

// The ordinary (non-transition) resume chain of the fixture checkpoint: the
// retirement fixture's resume as a CP would issue it, its recovery, the
// disposal of the recovered copy and the source cleanup, each with the node's
// execution and receipt. Every value is valid for the command it embeds; none
// carries host evidence. internal/nodeclient's delivery tests build the same
// chain from their own resume.

// Operation identifiers of the ordinary chain; distinct from every fixture
// identifier above.
var (
	OrdinaryRecoveryOperationID = strings.Repeat("0c", 16)
	OrdinaryDisposalOperationID = strings.Repeat("0d", 16)
	OrdinaryCleanupOperationID  = strings.Repeat("bd", 16)
)

// OrdinaryResume is the retirement fixture's resume made two minutes older,
// so the recovery evidence fits between it and the fixture's retirement. The
// CP binds a resume to its machine command; set MachineCommandSHA256 (for
// example with admissiontest.ResumeCommand) before building on it.
func OrdinaryResume() hostruntime.ResumeCommand {
	r := ResumeRetirementResult().Command.Resume
	r.Manifest.CreatedAt = r.Manifest.CreatedAt.Add(-2 * time.Minute)
	r.ManifestSHA256 = r.Manifest.SHA256()
	r.IssuedAt = r.IssuedAt.Add(-2 * time.Minute)
	return r
}

// OrdinaryRecovery is the recovery of the bound resume r: its command, the
// node's execution of it and the receipt.
func OrdinaryRecovery(r hostruntime.ResumeCommand) (hostruntime.OrdinaryResumeRecoveryCommand, hostruntime.OrdinaryResumeRecoveryExecution, hostruntime.OrdinaryResumeRecoveryResult) {
	old := ResumeRetirementResult().Command
	owner := old.ExpectedOwnership
	owner.ManifestSHA256 = r.ManifestSHA256
	identity := r.ResumeIdentity()
	owner.Resume = &identity
	exit := *owner.SourceExit
	exit.ExitedAt = r.Manifest.CreatedAt
	owner.SourceExit = &exit
	p := hostruntime.PersistentOwnership{Version: 1, Scope: "persistent_linux_ownership", OperationID: r.Identity.OperationID, CommandSHA256: r.SHA256(), ProfileSHA256: r.ProfileSHA256, RuntimeProfileSHA256: r.Manifest.Resources.SHA256(), NetworkMode: r.Manifest.Source.NetworkMode, RuntimeUID: 61001, RuntimeGID: 61001, BootID: r.CurrentCompatibility.HostBootID, Helper: hostruntime.ProcessIdentity{PID: 123, StartTicks: 42}, Work: hostruntime.ObjectIdentity{Device: 1, Inode: 1}, Jail: hostruntime.ObjectIdentity{Device: 1, Inode: 2}, RootDisk: hostruntime.ObjectIdentity{Device: 1, Inode: 3}, DataDisk: hostruntime.ObjectIdentity{Device: 1, Inode: 4}, Cgroup: hostruntime.ObjectIdentity{Device: 2, Inode: 5}, Namespace: hostruntime.ObjectIdentity{Device: 3, Inode: 6}, RootSize: r.Manifest.Artifacts.Root.Bytes, DataSize: r.Manifest.Artifacts.Data.Bytes, PreparedAtUTC: r.IssuedAt.Add(time.Second)}
	hash, _ := p.SHA256()
	l := hostruntime.LaunchedOwnership{Version: 1, Scope: "persistent_linux_launch", PreparedSHA256: hash, OperationID: p.OperationID, Process: hostruntime.ProcessIdentity{PID: 124, StartTicks: 44}, Executable: hostruntime.ObjectIdentity{Device: 1, Inode: 9}, LaunchedAt: p.PreparedAtUTC.Add(time.Second)}
	issued := l.LaunchedAt.Add(time.Second)
	c := hostruntime.OrdinaryResumeRecoveryCommand{Version: 1, OperationID: OrdinaryRecoveryOperationID, Resume: r, ExpectedOwnership: owner, Prepared: p, Launched: l, HistoricalHelperSHA256: old.HistoricalHelperSHA256, HistoricalProvenanceSHA256: old.HistoricalProvenanceSHA256, RecoveryHelperSHA256: strings.Repeat("3", 64), IssuedAt: issued, NotBefore: issued.Add(hostruntime.OrdinaryResumeRecoveryGrantDrain)}
	if !c.Valid() {
		panic("invalid ordinary recovery command")
	}
	at := c.NotBefore.Add(time.Second)
	q := hostruntime.OrdinaryResumeRecoveryPreparationRequest{Version: 1, Command: c, IssuedAt: at, ExpiresAt: at.Add(time.Minute)}
	prep := hostruntime.OrdinaryResumeRecoveryPreparation{Version: 1, CommandSHA256: c.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("4", 32), InventorySHA256: strings.Repeat("5", 64), SourceEvidenceSHA256: strings.Repeat("6", 64), Executor: hostruntime.OrdinaryResumeRecoveryExecutor{Version: 1, HostBootID: c.Prepared.BootID, Process: hostruntime.ProcessIdentity{PID: 125, StartTicks: 46}, Executable: hostruntime.ObjectIdentity{Device: 1, Inode: 10}, HelperSHA256: c.RecoveryHelperSHA256, ObservedAt: at}, PreparedAt: at, ExpiresAt: q.ExpiresAt}
	e := hostruntime.OrdinaryResumeRecoveryExecution{Command: c, Preparation: prep}
	result := hostruntime.OrdinaryResumeRecoveryResult{Version: 1, Command: c, Preparation: prep, ExecutionSHA256: e.SHA256(), FenceSHA256: c.FenceSHA256(), ProcessInventorySHA256: strings.Repeat("a", 64), ResourceInventorySHA256: strings.Repeat("b", 64), OriginalExecutorsAbsent: true, ResourcesDrained: true, PayloadPreserved: true, CompletedAt: at.Add(time.Second)}
	if !e.Valid() || !result.ValidFor(c) {
		panic("invalid ordinary recovery receipt")
	}
	return c, e, result
}

// OrdinaryDisposal is the disposal of the recovered copy of r: its command,
// the node's execution of it and the receipt.
func OrdinaryDisposal(r hostruntime.ResumeCommand) (hostruntime.OrdinaryResumeDisposalCommand, hostruntime.OrdinaryResumeDisposalExecution, hostruntime.OrdinaryResumeDisposalResult) {
	rc, _, recovery := OrdinaryRecovery(r)
	c := hostruntime.OrdinaryResumeDisposalCommand{Version: 1, OperationID: OrdinaryDisposalOperationID, Recovery: recovery, HelperSHA256: rc.RecoveryHelperSHA256, IssuedAt: recovery.CompletedAt}
	if !c.Valid() {
		panic("invalid ordinary disposal command")
	}
	at := c.IssuedAt.Add(time.Second)
	q := hostruntime.OrdinaryResumeDisposalPreparationRequest{Version: 1, Command: c, IssuedAt: at, ExpiresAt: at.Add(time.Minute)}
	x := recovery.Preparation.Executor
	x.HelperSHA256, x.ObservedAt = c.HelperSHA256, at
	prep := hostruntime.OrdinaryResumeDisposalPreparation{Version: 1, CommandSHA256: c.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("4", 32), InventorySHA256: strings.Repeat("5", 64), QuarantineSHA256: strings.Repeat("6", 64), Executor: x, RootBytes: rc.Prepared.RootSize, DataBytes: rc.Prepared.DataSize, PreparedAt: at, ExpiresAt: q.ExpiresAt}
	e := hostruntime.OrdinaryResumeDisposalExecution{Command: c, Preparation: prep}
	result := hostruntime.OrdinaryResumeDisposalResult{Version: 1, Command: c, Preparation: prep, ExecutionSHA256: e.SHA256(), TerminalFenceSHA256: recovery.FenceSHA256, QuarantineSHA256: prep.QuarantineSHA256, ObjectsRemoved: true, SourcePayloadPreserved: true, CheckpointPayloadPreserved: true, RemovedRootBytes: prep.RootBytes, RemovedDataBytes: prep.DataBytes, ReleasedCopyDiskMiB: c.CopyBudgetMiB(), CompletedAt: at.Add(time.Second)}
	if !e.Valid() || !result.ValidFor(c) {
		panic("invalid ordinary disposal receipt")
	}
	return c, e, result
}

// OrdinaryCleanup is the source cleanup after that disposal: its command,
// amounts, the node's execution of it and the receipt.
func OrdinaryCleanup(r hostruntime.ResumeCommand) (hostruntime.OrdinaryResumeCleanupCommand, hostruntime.OrdinaryResumeCleanupAmounts, hostruntime.OrdinaryResumeCleanupExecution, hostruntime.OrdinaryResumeCleanupResult) {
	d, _, disposal := OrdinaryDisposal(r)
	source := r.Manifest.Source
	c := hostruntime.OrdinaryResumeCleanupCommand{Version: 1, OperationID: OrdinaryCleanupOperationID, Disposal: disposal, HelperSHA256: d.HelperSHA256, IssuedAt: disposal.CompletedAt, StartOperationID: source.DiskOwnerOperationID, StartCommandSHA256: source.StartCommandSHA256, DiskOwnerOperationID: source.DiskOwnerOperationID, ProfileSHA256: source.ProfileSHA256, Checkpoints: []hostruntime.CheckpointPin{{CheckpointID: r.Manifest.CheckpointID, ManifestSHA256: r.ManifestSHA256}}, ChainSHA256: strings.Repeat("c", 64)}
	if !c.Valid() {
		panic("invalid ordinary cleanup command")
	}
	h := d.Recovery.Command.Prepared
	amounts := hostruntime.OrdinaryResumeCleanupAmounts{CheckpointCount: len(c.Checkpoints), CheckpointBytes: 4096, SourceCopyCount: len(c.Checkpoints) - 1, OriginalRootBytes: h.RootSize, OriginalDataBytes: h.DataSize}
	at := c.IssuedAt.Add(time.Second)
	q := hostruntime.OrdinaryResumeCleanupPreparationRequest{Version: 1, Command: c, IssuedAt: at, ExpiresAt: at.Add(time.Minute)}
	x := disposal.Preparation.Executor
	x.HelperSHA256, x.ObservedAt = c.HelperSHA256, at
	prep := hostruntime.OrdinaryResumeCleanupPreparation{Version: 1, CommandSHA256: c.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("4", 32), PlanSHA256: strings.Repeat("5", 64), RemainingInventorySHA256: strings.Repeat("6", 64), Executor: x, Amounts: amounts, PreparedAt: at, ExpiresAt: q.ExpiresAt}
	e := hostruntime.OrdinaryResumeCleanupExecution{Command: c, Preparation: prep}
	result := hostruntime.OrdinaryResumeCleanupResult{Version: 1, Command: c, Preparation: prep, ExecutionSHA256: e.SHA256(), PlanSHA256: prep.PlanSHA256, ChainSHA256: c.ChainSHA256, CheckpointArtifactsRemoved: true, SourceCopiesRemoved: true, OriginalOwnerRemoved: true, Removed: amounts, CompletedAt: at.Add(time.Second)}
	if !amounts.ValidFor(c) || !e.Valid() || !result.ValidFor(c) {
		panic("invalid ordinary cleanup receipt")
	}
	return c, amounts, e, result
}
