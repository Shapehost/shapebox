package transitiontest

import (
	"strconv"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/runtimeprofile"
)

// The ordinary checkpoint lifecycle of the fixture checkpoint (suspension,
// discovery, launched resume, recovery observation, collection, cleanup) and
// its cold recovery chain. Each builder panics unless its receipt is valid
// for the command it embeds, so a transport test can send it past the CP's
// self-consistency check to the record lookup behind it (the cross-node
// authorization matrix, findings register SEC-63). None of them is valid for
// a command the CP issued; they carry no host evidence.

// Identifiers of the lifecycle builders; distinct from every fixture
// identifier above.
var (
	DiscoveryChallengeID         = strings.Repeat("d1", 16)
	RecoveryChallengeID          = strings.Repeat("c1", 16)
	SuccessorCheckpointID        = strings.Repeat("c7", 16)
	SuccessorSuspendOperationID  = strings.Repeat("c8", 16)
	CheckpointCollectOperationID = strings.Repeat("c9", 16)
	CheckpointCleanupOperationID = strings.Repeat("ca", 16)
	ColdOperationID              = strings.Repeat("c0", 16)
	ColdAssignmentID             = strings.Repeat("c3", 16)
	ColdDisposalOperationID      = strings.Repeat("c4", 16)
	ColdLaunchRecoveryID         = strings.Repeat("c5", 16)
	ColdContainedRecoveryID      = strings.Repeat("c6", 16)
)

// runtimeIdentity is a live runtime of operation/hash on host boot.
func runtimeIdentity(operation, hash, boot string) checkpoint.RuntimeIdentity {
	return checkpoint.RuntimeIdentity{OperationID: operation, CommandSHA256: hash, HostBootID: boot, PID: 2000000100, StartTicks: 123, CgroupDevice: 1, CgroupInode: 2}
}

// runningStatus is a successful isolated running observation of
// operation/hash under the runtime shape, with the shape's cgroup limits.
func runningStatus(shape runtimeprofile.Shape, guestBoot, operation, hash, profile string, started time.Time) hostruntime.PersistentStatus {
	limits := map[string]string{"memory.max": strconv.FormatInt((shape.MemoryMiB+shape.OverheadMiB)<<20, 10), "cpu.max": strconv.FormatInt(shape.VCPUs*100000, 10) + " 100000", "pids.max": strconv.FormatInt(shape.PidsMax, 10)}
	return hostruntime.PersistentStatus{Version: 1, Scope: "persistent_linux_runtime", NetworkMode: "isolated_no_nic", OperationID: operation, CommandSHA256: hash, ProfileSHA256: profile, State: "running", GuestBootID: guestBoot, StartedAt: started, RuntimeProfile: &shape, RuntimeProfileSHA256: shape.SHA256(), Evidence: hostruntime.Evidence{GuestReady: true, BlockProbeVerified: true, VMState: "Running", GuestBootID: guestBoot, RuntimeUID: 61001, SeccompMode: 2, CgroupVerified: true, NetworkNamespaceVerified: true, ChrootVerified: true, CgroupLimits: limits}}
}

// Suspend is the suspension of the fixture checkpoint: its command and the
// node's receipt, whose manifest is the fixture manifest under that command.
func Suspend() (hostruntime.SuspendCommand, hostruntime.SuspendResult) {
	m := OrdinaryResume().Manifest
	source := m.Source
	source.SuspendCommandSHA256 = ""
	c := hostruntime.SuspendCommand{Network: m.Network, Version: 1, CheckpointID: m.CheckpointID, Source: source, Compatibility: m.Compatibility, Resources: m.Resources, IssuedAt: m.CreatedAt}
	manifest := m
	manifest.Source = c.ManifestSource()
	exit := checkpoint.ExitProof{Runtime: runtimeIdentity(source.StartOperationID, source.StartCommandSHA256, c.Compatibility.HostBootID), ReceiptSHA256: strings.Repeat("a", 64), ExitedAt: manifest.CreatedAt}
	r := hostruntime.SuspendResult{Version: 1, Command: c, Manifest: manifest, SourceExit: exit, CompletedAt: exit.ExitedAt}
	if !c.Valid() || !r.ValidFor(c) {
		panic("invalid suspend fixture")
	}
	return c, r
}

// Discovery is the node's compatibility discovery for the fixture checkpoint.
func Discovery() hostruntime.CheckpointDiscoveryResult {
	s, _ := Suspend()
	at := s.IssuedAt.Add(-time.Minute)
	d := hostruntime.CheckpointDiscovery{Version: 1, CheckpointID: s.CheckpointID, ChallengeID: DiscoveryChallengeID, Source: s.Source, Resources: s.Resources, IssuedAt: at, ExpiresAt: at.Add(30 * time.Second)}
	r := hostruntime.CheckpointDiscoveryResult{Network: s.Network, Version: 1, Discovery: d, RequestSHA256: d.SHA256(), Compatibility: s.Compatibility, ProfileSHA256: d.Source.ProfileSHA256, GuestBootID: d.Source.GuestBootID, ObservedAt: at}
	if !r.ValidFor(d) {
		panic("invalid discovery fixture")
	}
	return r
}

// Launched is the launched receipt of resume r (such as the bound
// OrdinaryResume).
func Launched(r hostruntime.ResumeCommand) hostruntime.ResumeResult {
	hash, m := r.SHA256(), r.Manifest
	s := runningStatus(m.Resources, m.Source.GuestBootID, r.Identity.OperationID, hash, r.ProfileSHA256, r.IssuedAt.Add(time.Second))
	result := hostruntime.ResumeResult{Version: 1, Command: r, Status: s, Runtime: runtimeIdentity(r.Identity.OperationID, hash, r.CurrentCompatibility.HostBootID), CompletedAt: s.StartedAt.Add(time.Second)}
	if !result.ValidFor(r) {
		panic("invalid launched resume fixture")
	}
	return result
}

// RecoveryObservation is the node's dead-resume observation of resume r,
// which must be bound to its machine command.
func RecoveryObservation(r hostruntime.ResumeCommand) hostruntime.CheckpointRecoveryProbeResult {
	launched := Launched(r)
	q := hostruntime.CheckpointRecoveryProbe{Version: 1, ChallengeID: RecoveryChallengeID, Resume: launched, IssuedAt: launched.CompletedAt, ExpiresAt: launched.CompletedAt.Add(30 * time.Second)}
	result := hostruntime.CheckpointRecoveryProbeResult{Version: 1, Probe: q, RequestSHA256: q.SHA256(), PreparedSHA256: strings.Repeat("a", 64), LaunchedSHA256: strings.Repeat("b", 64), ObservedAt: q.IssuedAt, Classification: hostruntime.CheckpointRecoveryClassification}
	if !result.ValidFor(q) {
		panic("invalid recovery observation fixture")
	}
	return result
}

// CheckpointCollect is the collection of the fixture checkpoint after its
// resume ran and was suspended into a successor checkpoint: the command and
// the node's receipt.
func CheckpointCollect() (hostruntime.CheckpointCollectCommand, hostruntime.CheckpointCollectResult) {
	s, target := Suspend()
	m := target.Manifest
	rc := OrdinaryResume()
	rc.Manifest, rc.ManifestSHA256, rc.ProfileSHA256 = m, m.SHA256(), s.Source.ProfileSHA256
	resumed := Launched(rc)
	next := s
	next.CheckpointID = SuccessorCheckpointID
	next.Source.StartOperationID = rc.Identity.OperationID
	next.Source.StartCommandSHA256 = rc.SHA256()
	next.Source.Generation = rc.Identity.MachineGeneration
	next.Source.AssignmentID = rc.Identity.AssignmentID
	next.Source.AssignmentEpoch = rc.Identity.AssignmentEpoch
	next.Source.SuspendOperationID = SuccessorSuspendOperationID
	next.IssuedAt = resumed.CompletedAt.Add(time.Second)
	nm := m
	nm.CheckpointID = next.CheckpointID
	nm.Source = next.ManifestSource()
	nm.CreatedAt = next.IssuedAt.Add(time.Second)
	successor := hostruntime.SuspendResult{Version: 1, Command: next, Manifest: nm, SourceExit: checkpoint.ExitProof{Runtime: resumed.Runtime, ReceiptSHA256: strings.Repeat("4", 64), ExitedAt: nm.CreatedAt.Add(time.Second)}, CompletedAt: nm.CreatedAt.Add(2 * time.Second)}
	c := hostruntime.CheckpointCollectCommand{Version: 1, OperationID: CheckpointCollectOperationID, NodeGenerationSHA256: s.Source.NodeGenerationSHA256, MachineID: s.Source.MachineID, NodeID: s.Source.NodeID, DiskOwnerOperationID: s.Source.DiskOwnerOperationID, ProfileSHA256: s.Source.ProfileSHA256, Target: target, Resume: resumed, Successor: successor}
	identity, runtime, source, exit := rc.ResumeIdentity(), resumed.Runtime, target.SourceExit, successor.SourceExit
	collection := checkpoint.CollectionReceipt{Version: 1, Manifest: m, Ownership: checkpoint.Ownership{Version: 1, CheckpointID: m.CheckpointID, ManifestSHA256: m.SHA256(), Revision: 5, Phase: "retired", SourceExit: &source, Resume: &identity, Runtime: &runtime, ResumeExit: &exit}, CollectedAt: successor.CompletedAt.Add(time.Second)}
	result := hostruntime.CheckpointCollectResult{Version: 1, Command: c, Collection: collection, CompletedAt: collection.CollectedAt.Add(time.Second), ArtifactsRemoved: true, BackingRemoved: true}
	if !c.Valid() || !result.ValidFor(c) {
		panic("invalid checkpoint collection fixture")
	}
	return c, result
}

// CheckpointCleanup is the source cleanup of the fixture checkpoint's
// machine under CheckpointCleanupOperationID: the command and the receipt.
func CheckpointCleanup() (hostruntime.CheckpointCleanupCommand, hostruntime.CheckpointCleanupResult) {
	r := OrdinaryResume()
	s := r.Manifest.Source
	c := hostruntime.CheckpointCleanupCommand{Version: 1, OperationID: CheckpointCleanupOperationID, NodeGenerationSHA256: s.NodeGenerationSHA256, MachineID: s.MachineID, NodeID: s.NodeID, StartOperationID: s.StartOperationID, StartCommandSHA256: s.StartCommandSHA256, DiskOwnerOperationID: s.DiskOwnerOperationID, ProfileSHA256: s.ProfileSHA256, Checkpoints: []hostruntime.CheckpointPin{{CheckpointID: r.Manifest.CheckpointID, ManifestSHA256: r.ManifestSHA256}}}
	at := r.IssuedAt
	result := hostruntime.CheckpointCleanupResult{Version: 1, Command: c, Deleted: hostruntime.DeleteReceipt{Version: 1, Scope: "persistent_linux_delete", OriginalOperationID: c.StartOperationID, CommandSHA256: c.StartCommandSHA256, DeleteOperationID: c.OperationID, ProfileSHA256: c.ProfileSHA256, DeletedAt: at, RuntimeStopped: true, DisksRemoved: true}, CompletedAt: at, ArtifactsRemoved: true}
	if !c.Valid() || !result.ValidFor(c) {
		panic("invalid checkpoint cleanup fixture")
	}
	return c, result
}

// Cold is the cold recovery under ColdOperationID after Abort(r): its
// command and the node's receipt of the fresh boot.
func Cold(r hostruntime.ResumeCommand) (hostruntime.CheckpointColdRecoveryCommand, hostruntime.CheckpointColdRecoveryResult) {
	_, a := Abort(r)
	old := a.Command.Resume
	c := hostruntime.CheckpointColdRecoveryCommand{Version: 1, Abort: a, Identity: checkpoint.ResumeIdentity{OperationID: ColdOperationID, AssignmentID: ColdAssignmentID, AssignmentEpoch: 1, MachineGeneration: old.Identity.MachineGeneration + 1, NodeGenerationSHA256: old.Identity.NodeGenerationSHA256}, IssuedAt: a.CompletedAt.Add(time.Second), ProcessLossAcknowledged: true, DiskConsistency: hostruntime.CheckpointColdDiskConsistency}
	hash, m := c.SHA256(), old.Manifest
	// A cold boot is a fresh guest boot: a new guest boot identifier.
	s := runningStatus(m.Resources, "21234567-89ab-cdef-0123-456789abcdee", c.Identity.OperationID, hash, strings.Repeat("f", 64), c.IssuedAt.Add(time.Second))
	compat := m.Compatibility
	compat.MicrocodeFingerprintSHA256 = strings.Repeat("4", 64)
	result := hostruntime.CheckpointColdRecoveryResult{Version: 1, Command: c, Status: s, Runtime: runtimeIdentity(c.Identity.OperationID, hash, compat.HostBootID), CurrentCompatibility: compat, CompletedAt: s.StartedAt.Add(time.Second), ProcessStateLost: true}
	if !c.Valid() || !result.ValidFor(c) {
		panic("invalid cold recovery fixture")
	}
	return c, result
}

// ColdDisposal is the disposal of r's cold attempt: command and receipt.
func ColdDisposal(r hostruntime.ResumeCommand) (hostruntime.CheckpointColdDisposalCommand, hostruntime.CheckpointColdDisposalResult) {
	cold, _ := Cold(r)
	c := hostruntime.CheckpointColdDisposalCommand{Version: 1, OperationID: ColdDisposalOperationID, Cold: cold, IssuedAt: cold.IssuedAt.Add(time.Second)}
	result := hostruntime.CheckpointColdDisposalResult{Version: 1, Command: c, FenceSHA256: c.FenceSHA256(), ColdCommandSHA256: cold.SHA256(), NoLaunchVerified: true, ArtifactsRemoved: true, CompletedAt: c.IssuedAt.Add(time.Second)}
	if !result.ValidFor(c) {
		panic("invalid cold disposal fixture")
	}
	return c, result
}

// ColdLaunchRecovery is the collection of r's dead cold executor: command
// and receipt.
func ColdLaunchRecovery(r hostruntime.ResumeCommand) (hostruntime.CheckpointColdLaunchRecoveryCommand, hostruntime.CheckpointColdLaunchRecoveryResult) {
	cold, _ := Cold(r)
	c := hostruntime.CheckpointColdLaunchRecoveryCommand{Version: 1, OperationID: ColdLaunchRecoveryID, Cold: cold, IssuedAt: cold.IssuedAt.Add(time.Second), TargetDataLossAcknowledged: true}
	result := hostruntime.CheckpointColdLaunchRecoveryResult{Version: 1, Command: c, FenceSHA256: c.FenceSHA256(), ColdCommandSHA256: cold.SHA256(), TargetProfileSHA256: strings.Repeat("a", 64), PreparedSHA256: strings.Repeat("b", 64), LaunchedSHA256: strings.Repeat("c", 64), HostBootID: cold.Abort.Command.Resume.Manifest.Compatibility.HostBootID, Helper: hostruntime.ProcessIdentity{PID: 200, StartTicks: 20}, Process: hostruntime.ProcessIdentity{PID: 201, StartTicks: 21}, ExecutorsExited: true, ResourcesRemoved: true, ArtifactsRemoved: true, CompletedAt: c.IssuedAt.Add(time.Second)}
	if !result.ValidFor(c) {
		panic("invalid cold launch recovery fixture")
	}
	return c, result
}

// ColdContainedRecovery is the collection of r's contained cold cgroup after
// its helper died: command and receipt.
func ColdContainedRecovery(r hostruntime.ResumeCommand) (hostruntime.CheckpointColdContainedRecoveryCommand, hostruntime.CheckpointColdContainedRecoveryResult) {
	cold, _ := Cold(r)
	c := hostruntime.CheckpointColdContainedRecoveryCommand{TerminationAcknowledged: true, Version: 1, OperationID: ColdContainedRecoveryID, Cold: cold, IssuedAt: cold.IssuedAt.Add(time.Second), TargetDataLossAcknowledged: true}
	at := c.IssuedAt.Add(time.Second)
	result := hostruntime.CheckpointColdContainedRecoveryResult{Version: 1, Command: c, FenceSHA256: c.FenceSHA256(), ColdCommandSHA256: cold.SHA256(), TargetProfileSHA256: strings.Repeat("a", 64), PreparedSHA256: strings.Repeat("b", 64), ContainmentSHA256: strings.Repeat("c", 64), HostBootID: cold.Abort.Command.Resume.Manifest.Compatibility.HostBootID, Helper: hostruntime.ProcessIdentity{PID: 200, StartTicks: 20}, Cgroup: hostruntime.ObjectIdentity{Device: 2, Inode: 5}, KillRequestedAt: at, DrainedAt: at, KillIssued: true, HelperExited: true, ResourcesRemoved: true, ArtifactsRemoved: true, CompletedAt: at.Add(time.Second)}
	if !result.ValidFor(c) {
		panic("invalid cold contained recovery fixture")
	}
	return c, result
}

// DamageStartup is a fenced disk boot on the original node.
func DamageStartup(prev hostruntime.ResumeCommand) hostruntime.CheckpointDamageRecoveryResult {
	_, f := DamageFence(prev, strings.Repeat("e", 32), strings.Repeat("ef", 16))
	id := checkpoint.ResumeIdentity{OperationID: strings.Repeat("ab", 16), AssignmentID: strings.Repeat("cd", 16), AssignmentEpoch: 1, MachineGeneration: prev.Identity.MachineGeneration + 1, NodeGenerationSHA256: prev.Identity.NodeGenerationSHA256}
	c := hostruntime.CheckpointDamageRecoveryCommand{Version: 1, MachineCommandSHA256: strings.Repeat("9", 64), Candidate: hostruntime.CheckpointDamageCandidate{Version: 1, Fence: f, FenceSHA256: f.SHA256(), Source: checkpoint.DamageSourceOwnerDisks, Identity: id, IssuedAt: f.CompletedAt, ProcessLossAcknowledged: true, DiskConsistency: hostruntime.CheckpointColdDiskConsistency}}
	m, h := prev.Manifest, c.SHA256()
	s := runningStatus(m.Resources, "41234567-89ab-cdef-0123-456789abcdee", id.OperationID, h, strings.Repeat("f", 64), f.CompletedAt.Add(time.Second))
	s.Evidence.RuntimeUID = 65538
	r := hostruntime.CheckpointDamageRecoveryResult{Version: 1, Command: c, Status: s, Runtime: runtimeIdentity(id.OperationID, h, m.Compatibility.HostBootID), CurrentCompatibility: m.Compatibility, CompletedAt: s.StartedAt.Add(time.Second), ProcessStateLost: true}
	if !r.ValidFor(c) {
		panic("invalid damage startup fixture")
	}
	return r
}
