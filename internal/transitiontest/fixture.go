// Package transitiontest supplies immutable, synthetic contract inputs for
// transport tests. It contains no runtime, host access, or execution authority.
package transitiontest

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/ccycv/agents-cloud/internal/checkpoint"
	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"sort"
	"strings"
	"time"
)

//go:embed fixture.json
var fixture []byte

func Resume() (hostruntime.TransitionResumeCommand, hostruntime.CheckpointResumeRetirementResult) {
	var v struct {
		Resume     hostruntime.TransitionResumeCommand          `json:"resume"`
		Retirement hostruntime.CheckpointResumeRetirementResult `json:"retirement"`
	}
	if json.Unmarshal(fixture, &v) != nil || !v.Resume.Valid() || !v.Retirement.ValidFor(v.Retirement.Command) {
		panic("invalid synthetic transition fixture")
	}
	return v.Resume, v.Retirement
}
func Terminal() hostruntime.TransitionTerminalCommand {
	c, _ := Resume()
	owner := checkpoint.TransitionOwnership{Version: 3, CheckpointID: c.Manifest.CheckpointID, ManifestSHA256: c.ManifestSHA256, Revision: c.PriorOwnership.Revision + 1, Phase: "transition_claimed", PriorOwnership: c.PriorOwnership, Transition: c.Proof, Resume: c.ResumeIdentity()}
	return hostruntime.TransitionTerminalCommand{Version: 1, OperationID: strings.Repeat("e", 32), Resume: c, ExpectedOwnership: owner, Kind: "never_launched", IssuedAt: c.IssuedAt.Add(time.Second)}
}
func Disposal() hostruntime.TransitionDisposalCommand {
	c := Terminal()
	at := c.IssuedAt
	p := hostruntime.TransitionTerminalPreparation{Version: 1, CommandSHA256: c.SHA256(), RequestSHA256: strings.Repeat("a", 64), SessionID: strings.Repeat("d", 32), InventorySHA256: strings.Repeat("b", 64), PreparedAt: at, ExpiresAt: at.Add(time.Minute)}
	r := hostruntime.TransitionTerminalResult{Version: 1, Command: c, Preparation: p, QuarantineSHA256: strings.Repeat("c", 64), RetainedDiskMiB: 64, CompletedAt: at.Add(time.Second)}
	return hostruntime.TransitionDisposalCommand{Version: 1, OperationID: strings.Repeat("7", 32), Retirement: r, IssuedAt: r.CompletedAt.Add(time.Second)}
}
func PredecessorDisposal() hostruntime.TransitionPredecessorDisposalCommand {
	c, r := Resume()
	return hostruntime.TransitionPredecessorDisposalCommand{Version: 1, OperationID: strings.Repeat("4", 32), Transition: c, Retirement: r, IssuedAt: c.IssuedAt.Add(time.Second)}
}

func AmbiguousDisposal() hostruntime.TransitionAmbiguousDisposalCommand {
	terminal := Terminal()
	c0 := terminal.Resume
	q := hostruntime.TransitionResumePreparationRequest{Version: 1, Command: c0, IssuedAt: c0.IssuedAt, ExpiresAt: c0.IssuedAt.Add(time.Minute)}
	p0 := hostruntime.TransitionResumePreparation{Version: 1, CommandSHA256: c0.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("1", 32), SourceProvenanceSHA256: c0.Evidence.Source.ProvenanceSHA256, TargetProvenanceSHA256: c0.Evidence.Target.ProvenanceSHA256, CurrentRootSHA256: generationHash(c0.Evidence.Target.Root), CurrentLaneSHA256: generationHash(c0.Evidence.Target.Qualification), PayloadInventorySHA256: strings.Repeat("2", 64), PreparedAt: q.IssuedAt, ExpiresAt: q.ExpiresAt}
	execution := hostruntime.TransitionResumeExecution{Version: 1, Request: q, Preparation: p0}
	at := execution.Preparation.PreparedAt.Add(time.Second)
	p := hostruntime.PersistentOwnership{Version: 1, Scope: "persistent_linux_ownership", OperationID: terminal.Resume.Identity.OperationID, CommandSHA256: terminal.Resume.SHA256(), ProfileSHA256: terminal.Resume.ProfileSHA256, RuntimeProfileSHA256: terminal.Resume.Manifest.Resources.SHA256(), NetworkMode: terminal.Resume.Manifest.Source.NetworkMode, RuntimeUID: 61001, RuntimeGID: 61001, BootID: terminal.Resume.CurrentCompatibility.HostBootID, Helper: hostruntime.ProcessIdentity{999, 2}, Work: hostruntime.ObjectIdentity{1, 2}, Jail: hostruntime.ObjectIdentity{1, 3}, RootDisk: hostruntime.ObjectIdentity{1, 4}, DataDisk: hostruntime.ObjectIdentity{1, 5}, Cgroup: hostruntime.ObjectIdentity{1, 6}, Namespace: hostruntime.ObjectIdentity{1, 7}, RootSize: 4096, DataSize: 4096, PreparedAtUTC: at}
	if p.NetworkMode == "restricted_ipv4_egress" {
		p.NetworkClaimSHA256 = strings.Repeat("8", 64)
	}
	c := hostruntime.TransitionAmbiguousCommand{Version: 1, OperationID: terminal.OperationID, Execution: execution, ExecutionGrantSHA256: strings.Repeat("9", 64), ExecutionGrantExpiresAt: at.Add(time.Second), ExpectedOwnership: terminal.ExpectedOwnership, Prepared: p, IssuedAt: at.Add(2 * time.Second)}
	if !c.Valid() {
		panic("invalid ambiguous command")
	}
	pin, _ := p.SHA256()
	a := hostruntime.TransitionAmbiguousAbsence{Version: 1, CommandSHA256: c.SHA256(), PreparedSHA256: pin, Cgroup: p.Cgroup, Helper: p.Helper, HelperAbsent: true, CgroupSubtreeEmpty: true, OwnedProcessesAbsent: true, ProcessInventorySHA256: strings.Repeat("1", 64), ResourceInventorySHA256: strings.Repeat("2", 64), ObservedAt: c.IssuedAt}
	if !a.ValidFor(c) {
		panic("invalid absence")
	}
	prep := hostruntime.TransitionAmbiguousPreparation{Version: 1, CommandSHA256: c.SHA256(), RequestSHA256: strings.Repeat("3", 64), SessionID: strings.Repeat("4", 32), InventorySHA256: strings.Repeat("5", 64), PreparedAt: c.IssuedAt, ExpiresAt: c.IssuedAt.Add(time.Minute)}
	result := hostruntime.TransitionAmbiguousResult{Version: 1, Command: c, Preparation: prep, Absence: a, QuarantineSHA256: strings.Repeat("6", 64), RetainedDiskMiB: 64, CompletedAt: c.IssuedAt.Add(time.Second)}
	executionRecovery := hostruntime.TransitionAmbiguousExecution{Command: c, Preparation: prep}
	if !result.ValidFor(c) || !executionRecovery.AcceptsResult(result) || result.StoreRetirement().PreparedSHA256 != pin || result.StoreRetirement().ReceiptSHA256 != result.SHA256() {
		panic("invalid exact ambiguous receipt")
	}

	disposal := hostruntime.TransitionAmbiguousDisposalCommand{Version: 1, OperationID: strings.Repeat("8", 32), Retirement: result, IssuedAt: result.CompletedAt.Add(time.Second)}
	if !disposal.Valid() {
		panic("ambiguous disposal command")
	}
	return disposal
}

func generationHash(g any) string {
	raw, _ := json.Marshal(g)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

//go:embed collect.json
var collectFixture []byte

func Collect() (hostruntime.TransitionCollectCommand, hostruntime.TransitionCollectResult) {
	var v struct {
		Command hostruntime.TransitionCollectCommand `json:"command"`
		Result  hostruntime.TransitionCollectResult  `json:"result"`
	}
	if json.Unmarshal(collectFixture, &v) != nil || !v.Command.Valid() || !v.Result.ValidFor(v.Command) {
		panic("invalid collection fixture")
	}
	return v.Command, v.Result
}
func Cleanup() hostruntime.TransitionCleanupCommand {
	c, _ := Collect()
	resume := c.Resume.Command
	return hostruntime.TransitionCleanupCommand{Version: 1, OperationID: strings.Repeat("e", 32), NodeGenerationSHA256: resume.Identity.NodeGenerationSHA256, MachineID: resume.Manifest.Source.MachineID, NodeID: resume.Manifest.Source.NodeID, StartOperationID: resume.Identity.OperationID, StartCommandSHA256: resume.SHA256(), DiskOwnerOperationID: resume.Manifest.Source.DiskOwnerOperationID, ProfileSHA256: resume.ProfileSHA256, Checkpoints: []hostruntime.CheckpointPin{{CheckpointID: resume.Manifest.CheckpointID, ManifestSHA256: resume.ManifestSHA256}}, Transitions: []hostruntime.TransitionCleanupEdge{{Resume: resume, Ownership: c.ExpectedOwnership}}, ResumeDisposals: c.PriorDisposals, IssuedAt: c.IssuedAt}
}

func CleanupResult(c hostruntime.TransitionCleanupCommand, at time.Time) hostruntime.TransitionCleanupResult {
	return hostruntime.TransitionCleanupResult{Version: 1, Command: c, Deleted: hostruntime.DeleteReceipt{Version: 1, Scope: "persistent_linux_delete", OriginalOperationID: c.StartOperationID, CommandSHA256: c.StartCommandSHA256, DeleteOperationID: c.OperationID, ProfileSHA256: c.ProfileSHA256, DeletedAt: at, RuntimeStopped: true, DisksRemoved: true}, ArtifactsRemoved: true, CompletedAt: at}
}
func CollectResult(c hostruntime.TransitionCollectCommand, at time.Time) hostruntime.TransitionCollectResult {
	_, r := Collect()
	r.Command = c
	r.Collection.CollectedAt = at
	r.CompletedAt = at
	return r
}

func Observation(at time.Time) hostruntime.TransitionOwnershipObservationRequest {
	c, _ := Collect()
	return hostruntime.TransitionOwnershipObservationRequest{Version: 1, ChallengeID: strings.Repeat("ab", 16), Resume: c.Resume, IssuedAt: at, ExpiresAt: at.Add(25 * time.Second)}
}
func ObservationResult(q hostruntime.TransitionOwnershipObservationRequest, signer *executiongrant.Signer, at time.Time) hostruntime.TransitionOwnershipObservationResult {
	collect, _ := Collect()
	c := q.Resume.Command
	g, e := signer.SignCheckpoint(executiongrant.CheckpointTransitionResumeScope, q.Resume.ExecutionSHA256, c.Manifest.Source.NodeID, c.Identity.NodeGenerationSHA256, c.Identity.OperationID, c.IssuedAt, c.IssuedAt.Add(30*time.Second))
	if e != nil {
		panic(e)
	}
	return hostruntime.TransitionOwnershipObservationResult{Version: 1, Request: q, Ownership: collect.ExpectedOwnership, ExecutionGrant: g, PreparedSHA256: strings.Repeat("a", 64), LaunchedSHA256: strings.Repeat("b", 64), ExitProofSHA256: generationHash(*collect.ExpectedOwnership.ResumeExit), ObservedAt: at}
}
func LargeCleanup() hostruntime.TransitionCleanupCommand {
	c := Cleanup()
	for i := 0; i < 1023; i++ {
		c.Checkpoints = append(c.Checkpoints, hostruntime.CheckpointPin{CheckpointID: fmt.Sprintf("%032x", i+100), ManifestSHA256: strings.Repeat("d", 64)})
	}
	sort.Slice(c.Checkpoints, func(i, j int) bool { return c.Checkpoints[i].CheckpointID < c.Checkpoints[j].CheckpointID })
	if !c.Valid() {
		panic("invalid large cleanup fixture")
	}
	return c
}
