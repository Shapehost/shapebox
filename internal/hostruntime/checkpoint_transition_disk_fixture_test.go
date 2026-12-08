package hostruntime

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// transitionExecutionOnDiskFixture materializes real snapshot payload hashes and
// typed history. Process/cgroup inode identities remain injected test evidence;
// this fixture does not claim real jailed execution or provenance qualification.
func transitionExecutionOnDiskFixture(t *testing.T, disposedPredecessor ...bool) (*PersistentManager, TransitionResumeResult, checkpoint.TransitionOwnership) {
	return transitionExecutionOnDiskDecoratedFixture(t, nil, disposedPredecessor...)
}

func transitionExecutionOnDiskDecoratedFixture(t *testing.T, decorate func(Profile, *CheckpointTransitionEvidence, time.Time, string), disposedPredecessor ...bool) (*PersistentManager, TransitionResumeResult, checkpoint.TransitionOwnership) {
	t.Helper()
	return transitionExecutionOnDiskFixtureWith(t, checkpointFixtureOptions{}, decorate, disposedPredecessor...)
}

func transitionExecutionOnDiskFixtureWith(t *testing.T, opts checkpointFixtureOptions, decorate func(Profile, *CheckpointTransitionEvidence, time.Time, string), disposedPredecessor ...bool) (*PersistentManager, TransitionResumeResult, checkpoint.TransitionOwnership) {
	t.Helper()
	_, prepared := ownershipFixture(t)
	p, s, old, _ := checkpointProjectionFixtureWith(t, opts, filepath.Join(t.TempDir(), "owner"), "fleet-runtime-identity")
	policy, evidence := transitionFixture()
	if len(disposedPredecessor) > 1 && disposedPredecessor[1] {
		bytes := []byte("audited transition terminal test executor")
		sum := sha256.Sum256(bytes)
		policy.TargetHelperSHA256 = fmt.Sprintf("%x", sum)
		for _, g := range []*HostGeneration{&evidence.Target.Root, &evidence.Target.Qualification} {
			g.HelperSHA256 = policy.TargetHelperSHA256
			g.Artifacts.Helper = policy.TargetHelperSHA256
			g.ResourceEnvelope.NodeExecutableSHA256 = policy.TargetHelperSHA256
		}
		if err := os.WriteFile(filepath.Join(p.Workspace, "terminal-test-executor"), bytes, 0555); err != nil {
			t.Fatal(err)
		}
	}

	// Checkpoint compatibility permits arbitrary host IDs; full generation
	// evidence requires the observed machine-ID digest. Bind it before hashing.
	s.Manifest.Compatibility.HostID = evidence.Source.Root.MachineIDHash
	s.Command.Compatibility = s.Manifest.Compatibility
	old.CurrentCompatibility = s.Manifest.Compatibility
	for _, env := range []*CheckpointTransitionEnvironment{&evidence.Source, &evidence.Target} {
		env.Compatibility = s.Manifest.Compatibility
		for _, g := range []*HostGeneration{&env.Root, &env.Qualification} {
			g.BootID = env.Compatibility.HostBootID
			g.MachineIDHash = env.Compatibility.HostID
			g.Kernel = env.Compatibility.HostKernel
			g.CPUIdentitySHA256 = env.Compatibility.CPUFingerprintSHA256
			g.RuntimeProfile = &s.Manifest.Resources
			g.RuntimeProfileSHA256 = s.Manifest.Resources.SHA256()
			g.Artifacts.Firecracker = s.Manifest.Source.FirecrackerSHA256
			g.Artifacts.Jailer = s.Manifest.Source.JailerSHA256
			g.Artifacts.Kernel = s.Manifest.Source.KernelSHA256
			g.Artifacts.RootFS = s.Manifest.Source.RootFSSHA256
			g.Artifacts.DataDisk = s.Manifest.Source.DataDiskSHA256
			g.Artifacts.Initrd = s.Manifest.Source.InitrdSHA256
		}
		env.Qualification.ProfileSHA256 = profileHash(p)
	}
	if decorate != nil {
		decorate(p, &evidence, s.Manifest.CreatedAt, s.Manifest.Source.NodeID)
		policy.SourceHelperSHA256 = evidence.Source.Root.HelperSHA256
		policy.TargetHelperSHA256 = evidence.Target.Root.HelperSHA256
	}
	transitionPins(&evidence)
	s.Command.Source.NodeGenerationSHA256 = evidence.SourceNodeGenerationSHA256
	s.Manifest.Source = s.Command.ManifestSource()
	artifactDir := filepath.Join(p.Workspace, "checkpoint-artifacts", s.Manifest.CheckpointID)
	for _, item := range []struct {
		name string
		a    *checkpoint.Artifact
	}{{checkpoint.RootFileName, &s.Manifest.Artifacts.Root}, {checkpoint.DataFileName, &s.Manifest.Artifacts.Data}, {checkpoint.MemoryFileName, &s.Manifest.Artifacts.Memory}, {checkpoint.StateFileName, &s.Manifest.Artifacts.State}} {
		f, e := os.OpenFile(filepath.Join(artifactDir, item.name), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
		if e != nil {
			t.Fatal(e)
		}
		if e = f.Truncate(item.a.Bytes); e != nil {
			f.Close()
			t.Fatal(e)
		}
		h := sha256.New()
		if _, e = io.Copy(h, f); e != nil {
			f.Close()
			t.Fatal(e)
		}
		item.a.SHA256 = fmt.Sprintf("%x", h.Sum(nil))
		if e = f.Sync(); e != nil {
			f.Close()
			t.Fatal(e)
		}
		f.Close()
	}
	old.Manifest = s.Manifest
	old.ManifestSHA256 = s.Manifest.SHA256()
	old.Identity.NodeGenerationSHA256 = evidence.SourceNodeGenerationSHA256
	retirement, retired := retirementFixture(old, s.SourceExit)
	var disposal *CheckpointResumeDisposalResult
	var plan *resumeRetirementPlan
	retainedPredecessor := len(disposedPredecessor) > 2 && disposedPredecessor[2]
	if retainedPredecessor {
		objects, bytes := transitionPredecessorTreeFixture(t, p, old.Identity.OperationID)
		plan = &resumeRetirementPlan{Version: 1, Command: retirement, Objects: objects, RetainedDiskMiB: (bytes + (1 << 20) - 1) >> 20}
		retired.QuarantineSHA256 = snapshotHash(*plan)
		retired.RetainedDiskMiB = plan.RetainedDiskMiB
		retired.Preparation.InventorySHA256 = retired.QuarantineSHA256
	}
	if len(disposedPredecessor) > 0 && disposedPredecessor[0] {
		plan = &resumeRetirementPlan{Version: 1, Command: retirement, Objects: []resumeRetirementObject{}, RetainedDiskMiB: 0}
		retired.QuarantineSHA256 = snapshotHash(*plan)
		retired.RetainedDiskMiB = 0
		retired.Preparation.InventorySHA256 = retired.QuarantineSHA256
		command := CheckpointResumeDisposalCommand{Version: 1, OperationID: strings.Repeat("7", 32), Retirement: retired, IssuedAt: retired.CompletedAt.Add(time.Second)}
		request := CheckpointResumeDisposalPreparationRequest{Version: 1, Command: command, IssuedAt: command.IssuedAt, ExpiresAt: command.IssuedAt.Add(time.Minute)}
		preparation := CheckpointResumeDisposalPreparation{Version: 1, CommandSHA256: command.SHA256(), RequestSHA256: request.SHA256(), SessionID: strings.Repeat("2", 32), InventorySHA256: strings.Repeat("3", 64), PreparedAt: request.IssuedAt, ExpiresAt: request.ExpiresAt}
		result := CheckpointResumeDisposalResult{Version: 1, Command: command, Preparation: preparation, QuarantineSHA256: retired.QuarantineSHA256, ObjectsRemoved: true, ReleasedCopyDiskMiB: command.CopyBudgetMiB(), CompletedAt: command.IssuedAt.Add(time.Second)}
		if !result.ValidFor(command) {
			t.Fatal("invalid predecessor disposal fixture")
		}
		disposal = &result
	}
	prior, err := retirement.ExpectedOwnership.WithUnlaunchedRetirement(s.Manifest, retired.StoreRetirement())
	if err != nil {
		t.Fatal(err)
	}
	policy.NotBefore = retired.CompletedAt
	policy.ExpiresAt = retired.CompletedAt.Add(time.Hour)
	if decorate != nil {
		policy.ExpiresAt = time.Now().UTC().Add(time.Hour)
	}
	evidence.PolicySHA256 = policy.SHA256()
	evidence.NodeID = s.Manifest.Source.NodeID
	evidence.CheckpointID = s.Manifest.CheckpointID
	evidence.ManifestSHA256 = s.Manifest.SHA256()
	evidence.ExpectedOwnershipSHA256 = checkpoint.OwnershipSHA256(prior)
	identity := old.Identity
	identity.OperationID = strings.Repeat("5", 32)
	identity.AssignmentID = strings.Repeat("6", 32)
	identity.MachineGeneration++
	identity.NodeGenerationSHA256 = evidence.TargetNodeGenerationSHA256
	identity.PreviousRetirementSHA256 = retired.StoreRetirement().SHA256()
	proof := checkpoint.ResumeTransitionProof{Version: 1, TransitionID: strings.Repeat("9", 32), ManifestSHA256: s.Manifest.SHA256(), PriorOwnershipSHA256: checkpoint.OwnershipSHA256(prior), PriorRevision: prior.Revision, SourceNodeGenerationSHA256: evidence.SourceNodeGenerationSHA256, TargetNodeGenerationSHA256: evidence.TargetNodeGenerationSHA256, PolicySHA256: policy.SHA256(), EvidenceSHA256: evidence.SHA256(), OperationID: identity.OperationID, AssignmentID: identity.AssignmentID, AssignmentEpoch: identity.AssignmentEpoch, MachineGeneration: identity.MachineGeneration}
	c := TransitionResumeCommand{Version: 1, TargetArtifactPolicyID: "target-policy", PreparationID: strings.Repeat("0", 32), ProfileSHA256: profileHash(p), MachineCommandSHA256: strings.Repeat("7", 64), Manifest: s.Manifest, ManifestSHA256: s.Manifest.SHA256(), Identity: identity, PriorOwnership: prior, Proof: proof, Policy: policy, Evidence: evidence, CurrentCompatibility: s.Manifest.Compatibility, IssuedAt: retired.CompletedAt.Add(time.Second)}
	if !c.Valid() {
		t.Fatalf("invalid full disk transition command: policy=%v evidence=%v source=%v target=%v diff=%v manifest=%v prior=%v", policy.ValidAt(c.IssuedAt), evidence.Valid(), transitionEnvironmentValid(evidence.Source), transitionEnvironmentValid(evidence.Target), ValidateCheckpointTransitionDiff(policy, evidence), c.Manifest.Valid(), prior.ValidFor(c.Manifest))
	}
	status := observationFixture()
	status.RuntimeProfile = &c.Manifest.Resources
	status.RuntimeProfileSHA256 = c.Manifest.Resources.SHA256()
	if opts.shape != nil {
		status.Evidence.CgroupLimits = runtimeCgroupLimits(*opts.shape)
	}
	status.OperationID = c.Identity.OperationID
	status.CommandSHA256 = c.SHA256()
	status.ProfileSHA256 = c.ProfileSHA256
	status.StartedAt = c.IssuedAt.Add(time.Second)
	runtime := checkpointRuntimeFixture(c.Identity.OperationID, c.SHA256(), c.CurrentCompatibility.HostBootID)
	execution := transitionPreparedExecutionFixture(c)
	key, keyErr := executiongrant.GenerateKey()
	if keyErr != nil {
		t.Fatal(keyErr)
	}
	signer, keyErr := executiongrant.NewSigner(key)
	if keyErr != nil {
		t.Fatal(keyErr)
	}
	grant, keyErr := signer.SignCheckpoint(executiongrant.CheckpointTransitionResumeScope, execution.SHA256(), c.Evidence.NodeID, c.Identity.NodeGenerationSHA256, c.Identity.OperationID, execution.Preparation.PreparedAt, execution.Preparation.PreparedAt.Add(30*time.Second))
	if keyErr != nil {
		t.Fatal(keyErr)
	}
	authorization := TransitionExecutionAuthorization{Version: 1, Execution: execution, Grant: grant}
	if !authorization.Valid(signer.PublicKey()) {
		t.Fatal("invalid signed fixture execution")
	}
	result := TransitionResumeResult{Version: 1, ExecutionSHA256: transitionPreparedExecutionFixture(c).SHA256(), Command: c, Status: status, Runtime: runtime, CompletedAt: status.StartedAt.Add(time.Second)}
	if !result.ValidFor(c) {
		t.Fatal("invalid disk transition result")
	}
	owner := checkpoint.TransitionOwnership{Version: 3, CheckpointID: c.Manifest.CheckpointID, ManifestSHA256: c.ManifestSHA256, Revision: prior.Revision + 2, Phase: "transition_running", PriorOwnership: prior, Transition: proof, Resume: c.ResumeIdentity(), Runtime: &runtime}
	if !owner.ValidFor(c.Manifest) {
		t.Fatal("invalid disk transition owner")
	}
	dir := filepath.Join(p.Workspace, "persistent-checkpoints")
	for path, v := range map[string]any{
		filepath.Join(artifactDir, "manifest.json"):                                                   s.Manifest.Canonical(),
		filepath.Join(p.Workspace, "checkpoint-artifacts", c.Manifest.CheckpointID+".ownership.json"): owner,
		filepath.Join(dir, s.Command.Source.SuspendOperationID+".suspend-intent.json"):                s.Command,
		filepath.Join(dir, s.Command.Source.SuspendOperationID+".suspended.json"):                     s,
		filepath.Join(dir, old.Identity.OperationID+".resume-intent.json"):                            old,
		filepath.Join(dir, old.Identity.OperationID+".resume-retirement-intent.json"):                 retirement,
		filepath.Join(dir, old.Identity.OperationID+".resume-retired.json"):                           retired,
		filepath.Join(dir, c.Identity.OperationID+".transition-resume-intent.json"):                   c,
		filepath.Join(dir, c.Identity.OperationID+".transition-execution.json"):                       authorization,
		filepath.Join(dir, c.Identity.OperationID+".transition-resumed.json"):                         result,
	} {
		raw, e := json.Marshal(v)
		if e != nil {
			t.Fatal(e)
		}
		if strings.HasSuffix(path, ".ownership.json") {
			raw = append(raw, '\n')
		}
		if e = os.WriteFile(path, raw, 0600); e != nil {
			t.Fatal(e)
		}
	}
	writeFixturePublicationProvenance(t, filepath.Dir(artifactDir), s.Manifest)
	if plan != nil {
		for _, name := range []string{"checkpoint-resume-retirements", "checkpoint-resume-disposals", "checkpoint-resume-quarantine"} {
			if _, err := checkpointDirectory(p.Workspace, name); err != nil {
				t.Fatal(err)
			}
		}
		if err := writeExclusive(filepath.Join(p.Workspace, "checkpoint-resume-retirements"), old.Identity.OperationID+".json", *plan); err != nil {
			t.Fatal(err)
		}
	}
	if disposal != nil {
		intent := resumeDisposalIntent{Version: 1, Command: disposal.Command, QuarantineSHA256: disposal.QuarantineSHA256}
		if err := writeExclusive(filepath.Join(p.Workspace, "checkpoint-resume-disposals"), old.Identity.OperationID+".json", intent); err != nil {
			t.Fatal(err)
		}
		if err := writeExclusive(dir, old.Identity.OperationID+".resume-disposed.json", *disposal); err != nil {
			t.Fatal(err)
		}
	}
	prepared.OperationID = c.Identity.OperationID
	prepared.CommandSHA256 = c.SHA256()
	prepared.ProfileSHA256 = c.ProfileSHA256
	prepared.RuntimeProfileSHA256 = p.RuntimeShape().SHA256()
	prepared.RuntimeUID = p.UID
	prepared.RuntimeGID = p.GID
	prepared.BootID = runtime.HostBootID
	prepared.Cgroup = ObjectIdentity{runtime.CgroupDevice, runtime.CgroupInode}
	if disposal != nil || retainedPredecessor {
		capture := filepath.Join(p.Workspace, "checkpoint-captures", c.Manifest.CheckpointID)
		if err := os.MkdirAll(capture, 0700); err != nil {
			t.Fatal(err)
		}
		for name, artifact := range map[string]checkpoint.Artifact{checkpoint.RootFileName: c.Manifest.Artifacts.Root, checkpoint.DataFileName: c.Manifest.Artifacts.Data, checkpoint.MemoryFileName: c.Manifest.Artifacts.Memory, checkpoint.StateFileName: c.Manifest.Artifacts.State} {
			transitionSparseFile(t, filepath.Join(capture, name), artifact.Bytes, 0600)
		}
		prepared = transitionCleanupRuntimeTree(t, p, prepared, c.Manifest, true)
	}
	if e := writePersistentPrepared(p.Workspace, prepared); e != nil {
		t.Fatal(e)
	}
	hash, _ := prepared.SHA256()
	launch := LaunchedOwnership{Version: 1, Scope: "persistent_linux_launch", OperationID: prepared.OperationID, PreparedSHA256: hash, Process: ProcessIdentity{runtime.PID, runtime.StartTicks}, Executable: ObjectIdentity{1, 9}, LaunchedAt: prepared.PreparedAtUTC.Add(time.Second)}
	if e := writePersistentLaunched(p.Workspace, prepared, launch); e != nil {
		t.Fatal(e)
	}
	if disposal != nil || retainedPredecessor {
		sourcePrepared := prepared
		sourcePrepared.OperationID = s.Manifest.Source.StartOperationID
		sourcePrepared.CommandSHA256 = s.Manifest.Source.StartCommandSHA256
		sourcePrepared = transitionCleanupRuntimeTree(t, p, sourcePrepared, c.Manifest, false)
		if err := writePersistentPrepared(p.Workspace, sourcePrepared); err != nil {
			t.Fatal(err)
		}
	}
	lock, e := persistentLock(p.Workspace)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { lock.Close() })
	m := &PersistentManager{ctx: context.Background(), p: p, lock: lock}
	if _, e := readCheckpointAccountingProjection(context.Background(), p); e != nil {
		t.Fatal("typed disk projection", e)
	}
	return m, result, owner
}
func TestTransitionDiskFixtureVerifiesPayloadAndHistory(t *testing.T) {
	m, r, o := transitionExecutionOnDiskFixture(t)
	store, e := checkpoint.OpenReader(filepath.Join(m.p.Workspace, "checkpoint-artifacts"))
	if e != nil {
		t.Fatal(e)
	}
	defer store.Close()
	manifest, e := store.Verify(context.Background(), r.Command.Manifest.CheckpointID, r.Command.ManifestSHA256)
	if e != nil || !manifest.Equal(r.Command.Manifest) {
		t.Fatal("payload verification", e)
	}
	actual, found, e := store.LookupTransitionOwnership(context.Background(), manifest.CheckpointID, manifest.SHA256())
	if e != nil || !found || actual.SHA256() != o.SHA256() {
		t.Fatal("typed owner", e)
	}
}

// These are real root-owned capture/backing objects and runtime-UID disks.
// Their process/cgroup fields still represent injected absence-test evidence.
func transitionSparseFile(t *testing.T, path string, size int64, mode os.FileMode) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, mode)
	if err != nil {
		t.Fatal(err)
	}
	if err = f.Truncate(size); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if err = f.Sync(); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
}
func transitionCleanupRuntimeTree(t *testing.T, p Profile, prepared PersistentOwnership, manifest checkpoint.Manifest, backing bool) PersistentOwnership {
	t.Helper()
	id := prepared.OperationID
	work := filepath.Join(p.Workspace, "persistent-disks", id)
	jail := filepath.Join(work, "jails", "firecracker", id, "root")
	if err := os.MkdirAll(jail, 0700); err != nil {
		t.Fatal(err)
	}
	object := func(path string) ObjectIdentity {
		var st unix.Stat_t
		if err := unix.Stat(path, &st); err != nil {
			t.Fatal(err)
		}
		return ObjectIdentity{Device: uint64(st.Dev), Inode: st.Ino}
	}
	prepared.Work = object(work)
	prepared.Jail = object(jail)
	for i, name := range []string{"root.ext4", "data.ext4"} {
		size := prepared.RootSize
		if i == 1 {
			size = prepared.DataSize
		}
		path := filepath.Join(jail, name)
		transitionSparseFile(t, path, size, 0600)
		if err := os.Chown(path, int(p.UID), int(p.GID)); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			prepared.RootDisk = object(path)
		} else {
			prepared.DataDisk = object(path)
		}
	}
	if backing {
		transitionSparseFile(t, filepath.Join(jail, "checkpoint-memory.bin"), manifest.Artifacts.Memory.Bytes, 0444)
		transitionSparseFile(t, filepath.Join(jail, "checkpoint-state.bin"), manifest.Artifacts.State.Bytes, 0444)
	}
	return prepared
}
