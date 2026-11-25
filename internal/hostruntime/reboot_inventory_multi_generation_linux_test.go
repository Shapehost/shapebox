//go:build linux

package hostruntime

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/checkpoint"
	"github.com/ccycv/agents-cloud/internal/executiongrant"
)

// multiGenerationRoot is a real protected retained root holding one owner
// whose checkpoint crossed a helper upgrade by a collected checkpoint
// transition (the design's G1 "collected" class), all on one pre-reboot boot:
//
//   - the qualification lane holds real smoke receipts for both lane
//     generations (the production qualification journal, run twice);
//   - the never-launched resume attempt was retired and its copy disposed by
//     the production executors (newRetiredResumeInventoryConfigured);
//   - the transition was claimed, launched and recorded by the production
//     launch core (executeTransitionResumeLocked), after exactly the two
//     durable writes the fleet makes before it (the execution record and the
//     transition route), as TestTransitionLaunchCoreClaimsOnceAndRecordsExactExecution
//     does; the live preparation session's provenance resolution is the only
//     step not run, and it writes nothing;
//   - its successor suspended on the target generation, and the source
//     checkpoint was collected by the production CollectTransitionCheckpoint.
//
// Step 1 of docs/design/multi-generation-reboot-contract.md: the fixture only
// pins today's refusal; nothing in production changes.
type multiGenerationRoot struct {
	f         retiredResumeInventory
	lineage   multiGenerationLineage
	policy    CheckpointTransitionPolicy
	evidence  CheckpointTransitionEvidence
	resumed   TransitionResumeResult
	collected TransitionCollectResult
	source    RecoveryInventoryRequest // version 2, qualified on the source lane generation
	target    RecoveryInventoryRequest // version 2, qualified on the target lane generation
	baseline  RecoveryGraph            // the source-lane graph accepted before the transition
}

func newMultiGenerationRoot(t *testing.T) multiGenerationRoot {
	t.Helper()
	ctx := context.Background()
	var out multiGenerationRoot
	var lane Profile
	// Bind the checkpoint's RAM compatibility to the lineage's observed host
	// identity before the checkpoint is hashed; restore the default after.
	inventoryFixtureCompatibility = func(c *checkpoint.Compatibility) {
		c.HostID = out.lineage.SourceLane.MachineIDHash
		c.HostKernel = out.lineage.SourceLane.Kernel
		c.CPUFingerprintSHA256 = out.lineage.SourceLane.CPUIdentitySHA256
	}
	t.Cleanup(func() { inventoryFixtureCompatibility = nil })
	configure := func(q *RecoveryInventoryRequest) {
		var e error
		if lane, e = laneWorkspace(q.FleetProfile); e != nil {
			t.Fatal(e)
		}
		envelope := envelopeFixture()
		out.lineage = newMultiGenerationLineage(multiGenerationInputs{Fleet: q.FleetProfile, Root: inventoryObject(t, q.FleetProfile.Workspace), Lane: inventoryObject(t, lane.Workspace), FilesystemType: q.OldGeneration.FilesystemType, BootID: q.OldGeneration.BootID, MachineIDHash: multiGenerationDigest("machine-id"), Kernel: "6.8.0-149-generic", CPUIdentitySHA256: multiGenerationDigest("cpu"), PreflightPolicySHA256: multiGenerationDigest("preflight policy"), Envelope: envelope, SourceHelper: multiGenerationDigest("helper A"), TargetHelper: multiGenerationDigest("helper B"), SourceCgroup: ObjectIdentity{Device: 1, Inode: 7}, TargetCgroup: ObjectIdentity{Device: 1, Inode: 8}})
		// The real qualification journal records the source lane generation.
		_, runner := fixture(t)
		runner.e.GuestReady = false
		receipt, e := run(ctx, lane, testID, runner, func(context.Context, Profile) (HostGeneration, error) { return out.lineage.SourceLane, nil })
		if e != nil || receipt.Success || receipt.HostGeneration.hash() != out.lineage.SourceGenerationSHA256 {
			t.Fatal("source lane qualification", e)
		}
		if e = os.MkdirAll(filepath.Join(lane.Workspace, "runs"), 0700); e != nil {
			t.Fatal(e)
		}
		q.Version = 2
		q.GenerationWorkspaceRole = RecoveryQualificationLane
		q.OldGeneration = *receipt.HostGeneration
	}
	out.f = newRetiredResumeInventoryConfigured(t, configure, false, true)
	f := out.f
	q := f.q
	if q.OldGeneration.hash() != out.lineage.SourceGenerationSHA256 {
		t.Fatal("inventory request is not qualified on the source lane generation")
	}
	baseline, e := InspectRecoveryInventory(ctx, q)
	if e != nil {
		t.Fatal("pre-transition root refused", e)
	}
	out.baseline = baseline

	// Helper upgrade: the same lane is qualified again on the target generation.
	_, runner := fixture(t)
	runner.e.GuestReady = false
	targetReceipt, e := run(ctx, lane, strings.Repeat("b", 32), runner, func(context.Context, Profile) (HostGeneration, error) { return out.lineage.TargetLane, nil })
	if e != nil || targetReceipt.HostGeneration.hash() != out.lineage.TargetGenerationSHA256 {
		t.Fatal("target lane qualification", e)
	}

	// The transition command, exactly as the control plane builds it.
	owner := q.Owners[0].OwnerOperationID
	root := q.FleetProfile.Workspace
	workspace := filepath.Join(root, "fleet", owner)
	retired := f.retired
	manifest := retired.Command.Resume.Manifest
	store, e := checkpoint.OpenReader(filepath.Join(workspace, "checkpoint-artifacts"))
	if e != nil {
		t.Fatal(e)
	}
	prior, e := store.Ownership(ctx, manifest.CheckpointID, manifest.SHA256())
	store.Close()
	if e != nil || prior.Phase != "resume_retryable" || len(prior.RetiredAttempts) != 1 {
		t.Fatal("retired ownership", e)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	policy := CheckpointTransitionPolicy{Version: 1, PolicyID: strings.Repeat("8", 32), Contract: CheckpointTransitionContract, AuditEvidenceSHA256: multiGenerationDigest("audit"), NotBefore: retired.CompletedAt, ExpiresAt: now.Add(time.Hour)}
	evidence := CheckpointTransitionEvidence{Version: 1, NodeID: manifest.Source.NodeID, CheckpointID: manifest.CheckpointID, ManifestSHA256: manifest.SHA256(), ExpectedOwnershipSHA256: checkpoint.OwnershipSHA256(prior),
		Source: CheckpointTransitionEnvironment{RootToLaneBindingSHA256: multiGenerationDigest("source binding"), ProvenanceSHA256: multiGenerationDigest("source provenance"), Compatibility: manifest.Compatibility},
		Target: CheckpointTransitionEnvironment{RootToLaneBindingSHA256: multiGenerationDigest("target binding"), ProvenanceSHA256: multiGenerationDigest("target provenance"), Compatibility: manifest.Compatibility}}
	out.policy, out.evidence = out.lineage.transition(policy, evidence)
	if out.evidence.Source.Compatibility != manifest.Compatibility {
		t.Fatal("lineage compatibility differs from the checkpoint's")
	}
	requireMultiGenerationLineageValid(t, out.lineage, out.policy, out.evidence)
	if !qualifiedLaneBinding(q.FleetProfile, out.lineage.SourceLane, inventoryComponent(t, lane.Workspace)) || !qualifiedLaneBinding(q.FleetProfile, out.lineage.TargetLane, inventoryComponent(t, lane.Workspace)) {
		t.Fatal("lineage does not bind the observed lane directory")
	}
	identity := retired.Command.Resume.Identity
	identity.OperationID = strings.Repeat("5", 32)
	identity.AssignmentID = strings.Repeat("6", 32)
	identity.MachineGeneration++
	identity.NodeGenerationSHA256 = out.evidence.TargetNodeGenerationSHA256
	identity.PreviousRetirementSHA256 = prior.RetiredAttempts[0].SHA256()
	proof := checkpoint.ResumeTransitionProof{Version: 1, TransitionID: strings.Repeat("9", 32), ManifestSHA256: manifest.SHA256(), PriorOwnershipSHA256: checkpoint.OwnershipSHA256(prior), PriorRevision: prior.Revision, SourceNodeGenerationSHA256: out.evidence.SourceNodeGenerationSHA256, TargetNodeGenerationSHA256: out.evidence.TargetNodeGenerationSHA256, PolicySHA256: out.policy.SHA256(), EvidenceSHA256: out.evidence.SHA256(), OperationID: identity.OperationID, AssignmentID: identity.AssignmentID, AssignmentEpoch: identity.AssignmentEpoch, MachineGeneration: identity.MachineGeneration}
	c := TransitionResumeCommand{Version: 1, TargetArtifactPolicyID: "target-policy", PreparationID: strings.Repeat("0", 32), ProfileSHA256: retired.Command.Resume.ProfileSHA256, MachineCommandSHA256: multiGenerationDigest("machine command"), Manifest: manifest, ManifestSHA256: manifest.SHA256(), Identity: identity, PriorOwnership: prior, Proof: proof, Policy: out.policy, Evidence: out.evidence, CurrentCompatibility: manifest.Compatibility, IssuedAt: now}
	if !c.Valid() {
		t.Fatalf("invalid lineage transition command: diff=%v manifest=%v", ValidateCheckpointTransitionDiff(c.Policy, c.Evidence), c.Manifest.Valid())
	}

	// The owner's runtime manager, derived from its fleet route as the fleet does.
	var sourceRoute fleetEntry
	raw, e := os.ReadFile(filepath.Join(root, "fleet", owner+".json"))
	if e != nil || decode(raw, &sourceRoute) != nil {
		t.Fatal("source route", e)
	}
	p := q.FleetProfile
	p.RuntimeProfile = cloneRuntimeProfile(sourceRoute.RuntimeProfile)
	p.RuntimeProfileSHA256 = sourceRoute.RuntimeProfileSHA256
	p.Workspace = workspace
	p.UID, p.GID = sourceRoute.RuntimeUID, sourceRoute.RuntimeGID
	p.PersistentNetworkMode = sourceRoute.NetworkMode
	p.networkWorkspace = root
	if profileHash(p) != c.ProfileSHA256 {
		t.Fatal("owner profile differs from the checkpoint's")
	}

	// The target runtime's protected disk tree, as for any launched resume;
	// its route, status, prepared and launched records are written below by
	// the launch path itself.
	id := identity.OperationID
	base := "fleet/" + owner + "/"
	prepared := f.add(owner, id, 65536)
	for _, name := range []string{"fleet/" + id + ".json", base + "persistent/" + id + ".intent.json", base + "persistent/" + id + ".started.json", base + "persistent-ownership/" + id + ".prepared.json", base + "persistent-ownership/" + id + ".launched.json"} {
		if e = os.Remove(filepath.Join(root, name)); e != nil {
			t.Fatal(e)
		}
	}
	// The suspend executor's capture, which the inventory fixture published
	// into the store from outside the root, stays where that executor leaves
	// it until collection removes it.
	for name, a := range map[string]checkpoint.Artifact{checkpoint.RootFileName: manifest.Artifacts.Root, checkpoint.DataFileName: manifest.Artifacts.Data, checkpoint.MemoryFileName: manifest.Artifacts.Memory, checkpoint.StateFileName: manifest.Artifacts.State} {
		if got := f.payload(base+"checkpoint-captures/"+manifest.CheckpointID+"/"+name, a.Bytes, 0600); got != a {
			t.Fatal("capture differs from the published artifact", name)
		}
	}
	pins, e := pinTransitionPayload(ctx, workspace, manifest)
	if e != nil {
		t.Fatal("pin transition payload", e)
	}
	defer pins.Close()
	q0 := TransitionResumePreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	prep := TransitionResumePreparation{Version: 1, CommandSHA256: c.SHA256(), RequestSHA256: q0.SHA256(), SessionID: strings.Repeat("b", 32), SourceProvenanceSHA256: c.Evidence.Source.ProvenanceSHA256, TargetProvenanceSHA256: c.Evidence.Target.ProvenanceSHA256, CurrentRootSHA256: c.Evidence.Target.Root.hash(), CurrentLaneSHA256: c.Evidence.Target.Qualification.hash(), PayloadInventorySHA256: pins.InventorySHA256(), PreparedAt: now, ExpiresAt: q0.ExpiresAt}
	execution := TransitionResumeExecution{Version: 1, Request: q0, Preparation: prep}
	key, e := executiongrant.GenerateKey()
	if e != nil {
		t.Fatal(e)
	}
	signer, e := executiongrant.NewSigner(key)
	if e != nil {
		t.Fatal(e)
	}
	grant, e := signer.SignCheckpoint(executiongrant.CheckpointTransitionResumeScope, execution.SHA256(), c.Evidence.NodeID, c.Identity.NodeGenerationSHA256, c.Identity.OperationID, now, now.Add(30*time.Second))
	if e != nil {
		t.Fatal(e)
	}
	authorization := TransitionExecutionAuthorization{Version: 1, Execution: execution, Grant: grant}
	if !authorization.ValidAt(signer.PublicKey(), time.Now().UTC()) {
		t.Fatal("invalid lineage authorization")
	}
	// The fleet's durable writes before the launch core (ExecuteTransitionResume).
	route := sourceRoute
	route.OperationID = id
	route.CommandSHA256 = c.SHA256()
	route.RestoreManifestSHA256 = ""
	if e = writeExclusive(filepath.Join(workspace, "persistent-checkpoints"), id+".transition-execution.json", authorization); e != nil {
		t.Fatal(e)
	}
	if e = writeExclusive(filepath.Join(root, "fleet"), id+".json", route); e != nil {
		t.Fatal(e)
	}
	lock, e := persistentLock(workspace)
	if e != nil {
		t.Fatal(e)
	}
	m := &PersistentManager{ctx: ctx, p: p, lock: lock}
	runtime := checkpointRuntimeFixture(id, c.SHA256(), q.OldGeneration.BootID)
	runtime.PID, runtime.StartTicks = 2000000104, 1004
	runtime.CgroupDevice, runtime.CgroupInode = prepared.Cgroup.Device, prepared.Cgroup.Inode
	status := observationFixture()
	status.Evidence.RuntimeUID = 65536
	status.GuestBootID = manifest.Source.GuestBootID
	status.Evidence.GuestBootID = manifest.Source.GuestBootID
	jail := filepath.Join(workspace, "persistent-disks", id, "jails/firecracker", id, "root")
	start := func(ctx context.Context, _ Profile, command TransitionResumeCommand, _ *transitionPayloadPins, guard func(context.Context) error) (persistentBackend, error) {
		// The real durable boundary: prepared resources exist before the
		// immediate guard, and the launched journal only after it.
		prepared.CommandSHA256 = command.SHA256()
		prepared.PreparedAtUTC = command.IssuedAt
		inventoryJSON(t, root, base+"persistent-ownership/"+id+".prepared.json", prepared)
		if err := guard(ctx); err != nil {
			return nil, err
		}
		// The restored memory and state backing a launched resume keeps in
		// its jail (as launchAfterRetirement does for an ordinary retry).
		f.payload(base+"persistent-disks/"+id+"/jails/firecracker/"+id+"/root/checkpoint-memory.bin", manifest.Artifacts.Memory.Bytes, 0444)
		f.payload(base+"persistent-disks/"+id+"/jails/firecracker/"+id+"/root/checkpoint-state.bin", manifest.Artifacts.State.Bytes, 0444)
		hash, _ := prepared.SHA256()
		launch := LaunchedOwnership{Version: 1, Scope: "persistent_linux_launch", OperationID: id, PreparedSHA256: hash, Process: ProcessIdentity{runtime.PID, runtime.StartTicks}, Executable: inventoryObject(t, filepath.Join(jail, "firecracker")), LaunchedAt: command.IssuedAt.Add(time.Second)}
		inventoryJSON(t, root, base+"persistent-ownership/"+id+".launched.json", launch)
		return &transitionLaunchTestBackend{forbiddenCheckpointBackend: forbiddenCheckpointBackend{t: t}, evidence: status.Evidence, runtime: runtime}, nil
	}
	verify := func(claimed bool) error { return transitionLaunchSourceFence(ctx, m.p, c, claimed) }
	if out.resumed, e = m.executeTransitionResumeLocked(ctx, authorization, pins, verify, start); e != nil || !out.resumed.ValidForExecution(execution) {
		t.Fatal("production transition launch core", e)
	}
	m.session = nil

	// The successor suspends on the target generation and the source
	// checkpoint is collected by the production collector.
	r := out.resumed
	at := time.Now().UTC()
	next := SuspendCommand{Version: 1, CheckpointID: strings.Repeat("2", 32), Source: r.Command.Manifest.Source, Compatibility: r.Command.CurrentCompatibility, Resources: r.Command.Manifest.Resources, IssuedAt: at}
	next.Source.SuspendCommandSHA256 = ""
	next.Source.SuspendOperationID = strings.Repeat("3", 32)
	next.Source.StartOperationID = r.Command.Identity.OperationID
	next.Source.StartCommandSHA256 = r.Command.SHA256()
	next.Source.Generation = r.Command.Identity.MachineGeneration
	next.Source.AssignmentID = r.Command.Identity.AssignmentID
	next.Source.AssignmentEpoch = r.Command.Identity.AssignmentEpoch
	next.Source.NodeGenerationSHA256 = r.Command.Identity.NodeGenerationSHA256
	next.Source.ArtifactPolicyID = r.Command.TargetArtifactPolicyID
	successorManifest := r.Command.Manifest
	successorManifest.CheckpointID = next.CheckpointID
	successorManifest.Source = next.ManifestSource()
	successorManifest.CreatedAt = at.Add(time.Millisecond)
	exit := checkpoint.ExitProof{Runtime: r.Runtime, ReceiptSHA256: multiGenerationDigest("successor exit"), ExitedAt: at.Add(2 * time.Millisecond)}
	successor := SuspendResult{Version: 1, Command: next, Manifest: successorManifest, SourceExit: exit, CompletedAt: at.Add(3 * time.Millisecond)}
	if !successor.ValidFor(next) {
		t.Fatal("invalid successor")
	}
	ownedStore, e := openTestOwnedCheckpointStore(filepath.Join(workspace, "checkpoint-artifacts"))
	if e != nil {
		t.Fatal(e)
	}
	owned, e := ownedStore.RecordTransitionExit(ctx, manifest.CheckpointID, r.Command.ManifestSHA256, r.Command.ResumeIdentity(), exit)
	ownedStore.Close()
	if e != nil {
		t.Fatal("record transition exit", e)
	}
	journals := filepath.Join(workspace, "persistent-checkpoints")
	for name, v := range map[string]any{id + ".resume-exited.json": exit, next.Source.SuspendOperationID + ".suspend-intent.json": next, next.Source.SuspendOperationID + ".suspended.json": successor} {
		if e = writeExclusive(journals, name, v); e != nil {
			t.Fatal(e)
		}
	}
	payload := filepath.Join(workspace, "checkpoint-artifacts", next.CheckpointID)
	if e = os.Mkdir(payload, 0700); e != nil {
		t.Fatal(e)
	}
	inventoryJSON(t, root, base+"checkpoint-artifacts/"+next.CheckpointID+"/manifest.json", successorManifest.Canonical())
	successorOwner := checkpoint.Ownership{Version: 1, CheckpointID: successorManifest.CheckpointID, ManifestSHA256: successorManifest.SHA256(), Revision: 1, Phase: "source_exited", SourceExit: &exit}
	ownershipRaw, e := json.Marshal(successorOwner)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(workspace, "checkpoint-artifacts", next.CheckpointID+".ownership.json"), append(ownershipRaw, '\n'), 0600); e != nil {
		t.Fatal(e)
	}
	graph, e := readCheckpointAccountingProjection(ctx, m.p)
	if e != nil {
		t.Fatal("projection before collection", e)
	}
	refs, complete := checkpointOwnerDisposalRefs(graph, owned.PriorOwnership)
	if !complete {
		t.Fatal("prior disposal not bound")
	}
	collect := TransitionCollectCommand{Version: 1, OperationID: strings.Repeat("e", 32), Resume: r, ExpectedOwnership: owned, Successor: successor, PriorDisposals: refs, IssuedAt: at.Add(4 * time.Millisecond)}
	if out.collected, e = m.CollectTransitionCheckpoint(ctx, collect); e != nil || !out.collected.ValidFor(collect) {
		t.Fatal("production transition collection", e)
	}

	// The runtime manager is done; release the owner lock the inventory takes.
	if e = lock.Close(); e != nil {
		t.Fatal(e)
	}
	m.lock = nil
	out.source = q
	out.target = q
	out.target.OldGeneration = *targetReceipt.HostGeneration
	return out
}

// TestRebootInventoryRefusesCollectedMultiGenerationLineage pins today's host
// refusal of a settled (collected) transition: under either single lane
// generation of the boot, and under the fleet-base version, the inventory
// refuses with RecoveryRefusalTransitionHistory, naming a record the
// production executors wrote. The same root was accepted before the
// transition, so the refusal is caused by the transition history alone.
func TestRebootInventoryRefusesCollectedMultiGenerationLineage(t *testing.T) {
	r := newMultiGenerationRoot(t)
	if r.baseline.Version != 2 || r.baseline.QualifiedGeneration.hash() != r.lineage.SourceGenerationSHA256 {
		t.Fatal("baseline graph is not qualified on the source lane")
	}
	owner := r.source.Owners[0].OwnerOperationID
	op := r.resumed.Command.Identity.OperationID
	// The executor-written transition records the refusal must be about.
	for _, name := range []string{
		"persistent-checkpoints/" + op + ".transition-execution.json",
		"persistent-checkpoints/" + op + ".transition-resume-intent.json",
		"persistent-checkpoints/" + op + ".transition-resumed.json",
		"checkpoint-transition-collections",
	} {
		if _, e := os.Lstat(filepath.Join(r.source.FleetProfile.Workspace, "fleet", owner, name)); e != nil {
			t.Fatal("executor record missing", name, e)
		}
	}
	legacy := r.source
	legacy.Version = 1
	legacy.GenerationWorkspaceRole = ""
	legacy.OldGeneration = r.lineage.SourceRoot
	for name, q := range map[string]RecoveryInventoryRequest{"source-lane": r.source, "target-lane": r.target, "fleet-base": legacy} {
		t.Run(name, func(t *testing.T) {
			_, e := InspectRecoveryInventory(context.Background(), q)
			var refusal *RecoveryInventoryRefusal
			if !errors.As(e, &refusal) || refusal.Reason != RecoveryRefusalTransitionHistory || !strings.HasPrefix(refusal.Path, "fleet/"+owner+"/") || !errors.Is(e, ErrRecoveryRequired) {
				t.Fatalf("collected transition lineage not refused as cross-generation history: %#v %v", refusal, e)
			}
			t.Log("refused", refusal.Reason, refusal.Path)
		})
	}
}
