//go:build linux

package hostruntime

// Two chained transitions (#498 review follow-up). transitionSuccessorChain
// is one link: the F.3 predecessor C0 claimed, retired and disposed, the
// transition T1 of C0 launched and suspended into its successor C1. The
// second link repeats the runbook on C1: an ordinary resume R1 of C1 claims
// it and is retired unlaunched and disposed (F.3-F.5 again), the transition
// T2 of C1 launches on the next node generation (another helper) and
// suspends into its successor C2. Every record is written exactly as the
// first link's on-disk fixture writes it; the successor suspend is the same
// writer (writeTransitionSuccessorAs), through the real checkpoint store.

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
)

type transitionTwoLinkChain struct {
	transitionSuccessorChain // link 1: c.r (T1), c.owner, c.successor (S1 into C1)
	// link 2
	r1         ResumeCommand // the ordinary resume of C1 retired unlaunched
	r2         TransitionResumeResult
	owner2     checkpoint.TransitionOwnership // after S2 (transition_exited)
	running2   checkpoint.TransitionOwnership // T2's owner before S2 (transition_running)
	successor2 SuspendResult                  // S2 into C2
	resume2    ResumeCommand                  // ordinary resume of C2
}

const (
	twoLinkRetirementID = "1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b"
	twoLinkDisposalID   = "7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b"
	twoLinkTransitionOp = "5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b"
	twoLinkAssignment   = "6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b"
	twoLinkTransitionID = "9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b"
	twoLinkCheckpoint   = "2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b"
	twoLinkSuspendOp    = "3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b"
	twoLinkResumeOp     = "a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2"
	twoLinkHelperSHA256 = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
)

// transitionTwoLinkChainFixture builds both links. With suspended false the
// second transition is left running (launched, no successor capture).
func transitionTwoLinkChainFixture(t *testing.T, diskLimit int64, suspended bool) transitionTwoLinkChain {
	t.Helper()
	c := transitionSuccessorChainFixture(t, diskLimit)
	m := c.m
	p := m.p
	s1 := c.successor
	r1 := c.resume
	exit1 := s1.SourceExit

	// F.3-F.5 on C1: R1 claimed C1, was retired unlaunched and disposed.
	retirement, retired := retirementFixture(r1, exit1)
	retirement.OperationID = twoLinkRetirementID
	retirement.IssuedAt = r1.IssuedAt.Add(time.Second)
	rq := CheckpointResumeRetirementPreparationRequest{Version: 1, Command: retirement, IssuedAt: retirement.IssuedAt, ExpiresAt: retirement.IssuedAt.Add(5 * time.Minute)}
	retired = CheckpointResumeRetirementResult{Version: 1, Command: retirement, FenceSHA256: retirement.FenceSHA256(), Preparation: CheckpointResumeRetirementPreparation{Version: 1, CommandSHA256: retirement.SHA256(), RequestSHA256: rq.SHA256(), SessionID: strings.Repeat("2b", 16), PreparedAt: retirement.IssuedAt.Add(time.Second), ExpiresAt: rq.ExpiresAt}, CompletedAt: retirement.IssuedAt.Add(2 * time.Second)}
	plan := resumeRetirementPlan{Version: 1, Command: retirement, Objects: []resumeRetirementObject{}, RetainedDiskMiB: 0}
	retired.QuarantineSHA256 = snapshotHash(plan)
	retired.Preparation.InventorySHA256 = retired.QuarantineSHA256
	if !retirement.Valid() || !retired.ValidFor(retirement) {
		t.Fatal("invalid second-link retirement")
	}
	command := CheckpointResumeDisposalCommand{Version: 1, OperationID: twoLinkDisposalID, Retirement: retired, IssuedAt: retired.CompletedAt.Add(time.Second)}
	request := CheckpointResumeDisposalPreparationRequest{Version: 1, Command: command, IssuedAt: command.IssuedAt, ExpiresAt: command.IssuedAt.Add(time.Minute)}
	preparation := CheckpointResumeDisposalPreparation{Version: 1, CommandSHA256: command.SHA256(), RequestSHA256: request.SHA256(), SessionID: strings.Repeat("3c", 16), InventorySHA256: strings.Repeat("3", 64), PreparedAt: request.IssuedAt, ExpiresAt: request.ExpiresAt}
	disposal := CheckpointResumeDisposalResult{Version: 1, Command: command, Preparation: preparation, QuarantineSHA256: retired.QuarantineSHA256, ObjectsRemoved: true, ReleasedCopyDiskMiB: command.CopyBudgetMiB(), CompletedAt: command.IssuedAt.Add(time.Second)}
	if !disposal.ValidFor(command) {
		t.Fatal("invalid second-link disposal")
	}
	prior, err := retirement.ExpectedOwnership.WithUnlaunchedRetirement(s1.Manifest, retired.StoreRetirement())
	if err != nil {
		t.Fatal(err)
	}

	// T2: the next helper generation. Its source environment is T1's target.
	policy := c.r.Command.Policy
	policy.PolicyID = strings.Repeat("1c", 16)
	policy.SourceHelperSHA256 = policy.TargetHelperSHA256
	policy.TargetHelperSHA256 = twoLinkHelperSHA256
	policy.NotBefore = retired.CompletedAt
	policy.ExpiresAt = retired.CompletedAt.Add(time.Hour)
	evidence := c.r.Command.Evidence
	raw, _ := json.Marshal(evidence.Target)
	var target CheckpointTransitionEnvironment
	if err = json.Unmarshal(raw, &target); err != nil {
		t.Fatal(err)
	}
	evidence.Source = c.r.Command.Evidence.Target
	for _, g := range []*HostGeneration{&target.Root, &target.Qualification} {
		g.HelperSHA256 = twoLinkHelperSHA256
		g.Artifacts.Helper = twoLinkHelperSHA256
		g.ResourceEnvelope.NodeExecutableSHA256 = twoLinkHelperSHA256
		g.CgroupInode += 2
	}
	target.ProvenanceSHA256 = strings.Repeat("5", 64)
	target.RootToLaneBindingSHA256 = strings.Repeat("6", 64)
	evidence.Target = target
	transitionPins(&evidence)
	evidence.PolicySHA256 = policy.SHA256()
	evidence.CheckpointID = s1.Manifest.CheckpointID
	evidence.ManifestSHA256 = s1.Manifest.SHA256()
	evidence.ExpectedOwnershipSHA256 = checkpoint.OwnershipSHA256(prior)
	if s1.Manifest.Source.NodeGenerationSHA256 != evidence.SourceNodeGenerationSHA256 {
		t.Fatal("second link source generation is not the first link's target")
	}
	identity := r1.Identity
	identity.OperationID = twoLinkTransitionOp
	identity.AssignmentID = twoLinkAssignment
	identity.MachineGeneration++
	identity.NodeGenerationSHA256 = evidence.TargetNodeGenerationSHA256
	identity.PreviousRetirementSHA256 = retired.StoreRetirement().SHA256()
	proof := checkpoint.ResumeTransitionProof{Version: 1, TransitionID: twoLinkTransitionID, ManifestSHA256: s1.Manifest.SHA256(), PriorOwnershipSHA256: checkpoint.OwnershipSHA256(prior), PriorRevision: prior.Revision, SourceNodeGenerationSHA256: evidence.SourceNodeGenerationSHA256, TargetNodeGenerationSHA256: evidence.TargetNodeGenerationSHA256, PolicySHA256: policy.SHA256(), EvidenceSHA256: evidence.SHA256(), OperationID: identity.OperationID, AssignmentID: identity.AssignmentID, AssignmentEpoch: identity.AssignmentEpoch, MachineGeneration: identity.MachineGeneration}
	t2 := TransitionResumeCommand{Version: 1, TargetArtifactPolicyID: "target-policy-2", PreparationID: strings.Repeat("0b", 16), ProfileSHA256: profileHash(p), MachineCommandSHA256: strings.Repeat("7", 64), Manifest: s1.Manifest, ManifestSHA256: s1.Manifest.SHA256(), Identity: identity, PriorOwnership: prior, Proof: proof, Policy: policy, Evidence: evidence, CurrentCompatibility: s1.Manifest.Compatibility, IssuedAt: disposal.CompletedAt.Add(time.Second)}
	if !t2.Valid() {
		t.Fatalf("invalid second transition: policy=%v evidence=%v diff=%v prior=%v", policy.ValidAt(t2.IssuedAt), evidence.Valid(), ValidateCheckpointTransitionDiff(policy, evidence), prior.ValidFor(t2.Manifest))
	}
	status := observationFixture()
	shape := m5G3Shape
	status.RuntimeProfile = &shape
	status.RuntimeProfileSHA256 = shape.SHA256()
	status.Evidence.CgroupLimits = runtimeCgroupLimits(shape)
	status.OperationID = t2.Identity.OperationID
	status.CommandSHA256 = t2.SHA256()
	status.ProfileSHA256 = t2.ProfileSHA256
	status.StartedAt = t2.IssuedAt.Add(time.Second)
	runtime := checkpointRuntimeFixture(t2.Identity.OperationID, t2.SHA256(), t2.CurrentCompatibility.HostBootID)
	runtime.PID = 2000000300
	execution := transitionPreparedExecutionFixture(t2)
	key, err := executiongrant.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := executiongrant.NewSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	grant, err := signer.SignCheckpoint(executiongrant.CheckpointTransitionResumeScope, execution.SHA256(), t2.Evidence.NodeID, t2.Identity.NodeGenerationSHA256, t2.Identity.OperationID, execution.Preparation.PreparedAt, execution.Preparation.PreparedAt.Add(30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	authorization := TransitionExecutionAuthorization{Version: 1, Execution: execution, Grant: grant}
	result := TransitionResumeResult{Version: 1, ExecutionSHA256: execution.SHA256(), Command: t2, Status: status, Runtime: runtime, CompletedAt: status.StartedAt.Add(time.Second)}
	if !result.ValidFor(t2) {
		t.Fatal("invalid second transition result")
	}
	running := checkpoint.TransitionOwnership{Version: 3, CheckpointID: s1.Manifest.CheckpointID, ManifestSHA256: t2.ManifestSHA256, Revision: prior.Revision + 2, Phase: "transition_running", PriorOwnership: prior, Transition: proof, Resume: t2.ResumeIdentity(), Runtime: &runtime}
	if !running.ValidFor(t2.Manifest) {
		t.Fatal("invalid second transition owner")
	}
	dir := filepath.Join(p.Workspace, "persistent-checkpoints")
	for path, v := range map[string]any{
		filepath.Join(p.Workspace, "checkpoint-artifacts", s1.Manifest.CheckpointID+".ownership.json"): running,
		filepath.Join(dir, r1.Identity.OperationID+".resume-intent.json"):                              r1,
		filepath.Join(dir, r1.Identity.OperationID+".resume-retirement-intent.json"):                   retirement,
		filepath.Join(dir, r1.Identity.OperationID+".resume-retired.json"):                             retired,
		filepath.Join(dir, t2.Identity.OperationID+".transition-resume-intent.json"):                   t2,
		filepath.Join(dir, t2.Identity.OperationID+".transition-execution.json"):                       authorization,
		filepath.Join(dir, t2.Identity.OperationID+".transition-resumed.json"):                         result,
	} {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasSuffix(path, ".ownership.json") {
			raw = append(raw, '\n')
		} else if _, err = os.Lstat(path); !os.IsNotExist(err) {
			t.Fatal("second link record collides with the first", path, err)
		}
		if err = os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err = writeExclusive(filepath.Join(p.Workspace, "checkpoint-resume-retirements"), r1.Identity.OperationID+".json", plan); err != nil {
		t.Fatal(err)
	}
	if err = writeExclusive(filepath.Join(p.Workspace, "checkpoint-resume-disposals"), r1.Identity.OperationID+".json", resumeDisposalIntent{Version: 1, Command: command, QuarantineSHA256: disposal.QuarantineSHA256}); err != nil {
		t.Fatal(err)
	}
	if err = writeExclusive(dir, r1.Identity.OperationID+".resume-disposed.json", disposal); err != nil {
		t.Fatal(err)
	}
	// T2's runtime: prepared/launched ownership and its restored backing tree.
	// C1's capture is the one S1 wrote; T1's tree is the source runtime.
	prepared, err := readPersistentPrepared(p.Workspace, c.r.Command.Identity.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	prepared.OperationID = t2.Identity.OperationID
	prepared.CommandSHA256 = t2.SHA256()
	prepared.ProfileSHA256 = t2.ProfileSHA256
	prepared.BootID = runtime.HostBootID
	prepared.Cgroup = ObjectIdentity{runtime.CgroupDevice, runtime.CgroupInode}
	prepared = transitionCleanupRuntimeTree(t, p, prepared, t2.Manifest, true)
	if err = writePersistentPrepared(p.Workspace, prepared); err != nil {
		t.Fatal(err)
	}
	hash, _ := prepared.SHA256()
	if err = writePersistentLaunched(p.Workspace, prepared, LaunchedOwnership{Version: 1, Scope: "persistent_linux_launch", OperationID: prepared.OperationID, PreparedSHA256: hash, Process: ProcessIdentity{runtime.PID, runtime.StartTicks}, Executable: ObjectIdentity{1, 9}, LaunchedAt: prepared.PreparedAtUTC.Add(time.Second)}); err != nil {
		t.Fatal(err)
	}
	// The helper routes the second link's operations to the same owner.
	ownerID := s1.Manifest.Source.DiskOwnerOperationID
	for id, h := range map[string]string{r1.Identity.OperationID: r1.SHA256(), t2.Identity.OperationID: t2.SHA256()} {
		v := fleetEntry{Version: 1, Owner: ownerID, OperationID: id, CommandSHA256: h, RuntimeProfile: &shape, RuntimeProfileSHA256: shape.SHA256(), RuntimeUID: 200000, RuntimeGID: 200000, NetworkMode: "isolated_no_nic", ProfileSHA256: profileHash(c.fleet.p)}
		if err = writeExclusive(c.fleet.dir, id+".json", v); err != nil {
			t.Fatal(err)
		}
	}
	out := transitionTwoLinkChain{transitionSuccessorChain: c, r1: r1, r2: result, owner2: running, running2: running}
	if !suspended {
		if _, err = readCheckpointAccountingProjection(context.Background(), p); err != nil {
			t.Fatal("two-link projection (running)", err)
		}
		return out
	}
	out.successor2, out.owner2 = writeTransitionSuccessorAs(t, m, result, twoLinkCheckpoint, twoLinkSuspendOp, result.CompletedAt.Add(time.Second))
	src := out.successor2.Manifest.Source
	out.resume2 = ResumeCommand{Version: 1, ProfileSHA256: profileHash(p), Manifest: out.successor2.Manifest, ManifestSHA256: out.successor2.Manifest.SHA256(), Identity: checkpoint.ResumeIdentity{OperationID: twoLinkResumeOp, MachineGeneration: src.Generation + 1, AssignmentID: strings.Repeat("b3", 16), AssignmentEpoch: 1, NodeGenerationSHA256: src.NodeGenerationSHA256}, CurrentCompatibility: out.successor2.Manifest.Compatibility, IssuedAt: out.successor2.CompletedAt.Add(time.Second)}
	if !out.resume2.Valid() {
		t.Fatal("invalid second successor resume command")
	}
	if _, err = readCheckpointAccountingProjection(context.Background(), p); err != nil {
		t.Fatal("two-link projection", err)
	}
	return out
}

// twoLinkCollectCommand is the K.2 collection of one link (T into its successor).
func twoLinkCollectCommand(t *testing.T, m *PersistentManager, r TransitionResumeResult, owner checkpoint.TransitionOwnership, successor SuspendResult, op string) TransitionCollectCommand {
	t.Helper()
	g, err := readCheckpointAccountingProjection(context.Background(), m.p)
	if err != nil {
		t.Fatal(err)
	}
	refs, complete := checkpointOwnerDisposalRefs(g, owner.PriorOwnership)
	if !complete {
		t.Fatal("link predecessor disposal absent")
	}
	return TransitionCollectCommand{Version: 1, OperationID: op, Resume: r, ExpectedOwnership: owner, Successor: successor, PriorDisposals: refs, IssuedAt: successor.CompletedAt.Add(2 * time.Second)}
}
