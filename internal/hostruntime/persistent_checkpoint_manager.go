package hostruntime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

// checkpointDirectory never repairs an existing unsafe directory. Both journal
// and artifacts are private helper-owned state, not tenant-provided paths.
func checkpointDirectory(workspace, name string) (string, error) {
	dir := filepath.Join(workspace, name)
	if err := os.Mkdir(dir, 0700); err != nil && !os.IsExist(err) {
		return "", err
	}
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() || st.Mode().Perm() != 0700 || !ownedByCurrentUser(st) {
		return "", ErrRecoveryRequired
	}
	return dir, syncDir(workspace)
}

// Suspend captures an execution checkpoint and fences its original process.
// The manager retains its workspace lock: ordinary cold lifecycle operations
// cannot turn an interrupted checkpoint into a second execution.
func (m *PersistentManager) Suspend(ctx context.Context, c SuspendCommand) (SuspendResult, error) {
	return m.suspend(ctx, c, CurrentCheckpointCompatibility)
}

// suspend takes the host compatibility observer so that root tests without a
// KVM-capable x86 host can drive the real capture, exit and receipt path.
func (m *PersistentManager) suspend(ctx context.Context, c SuspendCommand, observe func(context.Context, Profile) (checkpoint.Compatibility, error)) (out SuspendResult, err error) {
	timer := suspendTimerFrom(ctx)
	defer func() { timer.finish(err) }()
	timer.enter(SuspendStageLockWait)
	m.mu.Lock()
	defer m.mu.Unlock()
	timer.enter(SuspendStageAdmission)
	return m.suspendLocked(ctx, c, observe, timer)
}

// suspendLocked runs under m.mu. timer is nil without an observer.
func (m *PersistentManager) suspendLocked(ctx context.Context, c SuspendCommand, observe func(context.Context, Profile) (checkpoint.Compatibility, error), timer *suspendTimer) (_ SuspendResult, failure error) {
	var zero SuspendResult
	if !c.Valid() {
		return zero, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if m.closed || m.ctx.Err() != nil {
		return zero, ErrRecoveryRequired
	}
	if m.lock == nil {
		if err := m.checkpointOpenLocked(ctx); err != nil {
			return zero, err
		}
	}
	// SEC-90 slice 3: the journal is held by descriptor from here on; the
	// projection is read and every record read and written below it.
	j, err := openCheckpointJournal(m.p.Workspace)
	if err != nil {
		return zero, err
	}
	defer j.Close()
	if err = j.ensure(); err != nil {
		return zero, err
	}
	receiptName := c.Source.SuspendOperationID + ".suspended.json"
	if raw, err := j.read(receiptName, true); err == nil {
		var old SuspendResult
		if decode(raw, &old) != nil || old.ValidateFor(c) != nil {
			return zero, ErrProfileConflict
		}
		store, err := checkpoint.OpenReader(filepath.Join(m.p.Workspace, "checkpoint-artifacts"))
		if err != nil {
			return zero, err
		}
		defer store.Close()
		owner, err := store.Ownership(ctx, old.Manifest.CheckpointID, old.Manifest.SHA256())
		if err != nil {
			return zero, err
		}
		if owner.Relinquishment != nil || owner.SourceExit == nil || *owner.SourceExit != old.SourceExit {
			return zero, ErrRecoveryRequired
		}
		timer.replay()
		return old, nil
	} else if !os.IsNotExist(err) {
		return zero, err
	}
	// Any prior intent requires explicit reconciliation; retries never repeat Pause
	// or snapshot capture after an ambiguous write or lost acknowledgement.
	entries, err := j.names(0)
	if err != nil {
		return zero, err
	}
	if len(entries) != 0 {
		graph, err := readCheckpointAccountingProjectionJ(ctx, j, m.p)
		if err != nil {
			return zero, err
		}
		// A retained intent for this source refuses first, typed, so the
		// helper's cause names it (intent_retained); it still matches
		// ErrRecoveryRequired. Checked before the predecessor checks: for a
		// source started by its create operation the retained intent is the
		// only record here, and transitionSuspendParent below would refuse
		// it untyped (W3″). Only the error's type changes; every case that
		// refused still refuses.
		for _, old := range graph.suspends {
			if old.Source.StartOperationID == c.Source.StartOperationID {
				return zero, ErrSuspendIntentRetained
			}
		}
		// CKP-105 S3: an aborted suspend operation or checkpoint never
		// publishes; only a new pair is admitted.
		for id, old := range graph.settledSuspends {
			if id == c.Source.SuspendOperationID || old.CheckpointID == c.CheckpointID {
				return zero, ErrSuspendAborted
			}
		}
		// Settled suspend aborts alone (graph.present false) leave an
		// ordinary owner, as an empty journal does.
		prior, resumed := graph.resumed[c.Source.StartOperationID]
		if graph.present && resumed {
			if prior.Command.SHA256() != c.Source.StartCommandSHA256 || prior.Command.Identity.MachineGeneration != c.Source.Generation || prior.Command.Identity.AssignmentID != c.Source.AssignmentID || prior.Command.Identity.AssignmentEpoch != c.Source.AssignmentEpoch {
				return zero, ErrRecoveryRequired
			}
		} else if graph.present {
			if _, err := transitionSuspendParent(graph, c); err != nil {
				return zero, err
			}
		}
	}
	b, ok := m.session.(persistentCheckpointBackend)
	if !ok || m.lock == nil || m.active.State != "running" {
		return zero, ErrBusy
	}
	s := c.Source
	if s.StartOperationID != m.active.OperationID || s.StartCommandSHA256 != m.active.CommandSHA256 || s.GuestBootID != m.active.GuestBootID || s.ProfileSHA256 != profileHash(m.p) || s.NetworkMode != persistentNetworkMode(m.p) || c.Resources != m.p.RuntimeShape() || s.KernelSHA256 != m.p.Kernel.SHA256 || s.RootFSSHA256 != m.p.RootFS.SHA256 || s.DataDiskSHA256 != m.p.DataDisk.SHA256 || s.FirecrackerSHA256 != m.p.Firecracker.SHA256 || s.JailerSHA256 != m.p.Jailer.SHA256 {
		return zero, ErrProfileConflict
	}
	initrd := ""
	if m.p.Initrd != nil {
		initrd = m.p.Initrd.SHA256
	}
	if s.InitrdSHA256 != initrd {
		return zero, ErrProfileConflict
	}
	lineage, err := readRestartLineage(m.p.Workspace)
	if err != nil {
		return zero, err
	}
	if err = checkColdOrigin(ctx, m.p.Workspace, profileHash(m.p), c.ColdOrigin); err != nil {
		return zero, err
	}
	generation, diskOwner := int64(1), s.StartOperationID
	if c.ColdOrigin != nil {
		generation, diskOwner = c.ColdOrigin.ColdGeneration, c.ColdOrigin.ColdOperationID
	}
	if phase, exists := lineage.Records[s.StartOperationID]; exists {
		if !phase.Launch || phase.Record.Spec.CommandSHA256 != s.StartCommandSHA256 {
			return zero, ErrRecoveryRequired
		}
		generation, diskOwner = phase.Record.Spec.Generation, phase.Record.Spec.DiskOwnerOperationID
	}
	if graph, e := readCheckpointAccountingProjectionJ(ctx, j, m.p); e != nil {
		return zero, e
	} else if prior, ok := graph.resumed[s.StartOperationID]; ok {
		generation = prior.Command.Identity.MachineGeneration
		diskOwner = prior.Command.Manifest.Source.DiskOwnerOperationID
	} else if _, ok := graph.transitionResumed[s.StartOperationID]; ok {
		prior, e := transitionSuspendParent(graph, c)
		if e != nil {
			return zero, e
		}
		generation = prior.Identity.MachineGeneration
		diskOwner = prior.Manifest.Source.DiskOwnerOperationID
	}
	if s.Generation != generation || s.DiskOwnerOperationID != diskOwner {
		return zero, ErrProfileConflict
	}
	actual, err := observe(ctx, m.p)
	if err != nil {
		return zero, err
	}
	if actual != c.Compatibility {
		return zero, ErrProfileConflict
	}
	network, err := checkpointBackendNetwork(ctx, m.session, m.p)
	if err != nil {
		return zero, err
	}
	if !network.Equal(c.Network) {
		return zero, ErrProfileConflict
	}
	_, err = checkpointDirectory(m.p.Workspace, "checkpoint-artifacts")
	if err != nil {
		return zero, err
	}
	store, err := m.openOwnedCheckpointStore()
	if err != nil {
		return zero, err
	}
	defer store.Close()
	if err = j.write(c.Source.SuspendOperationID+".suspend-intent.json", c); err != nil {
		return zero, err
	}
	// From here every return leaves the intent retained. Each one names its
	// step (CheckpointSuspendFailure) for the helper's typed cause, and the
	// manager keeps that cause for its typed lifecycle-lookup answer
	// (LookupSuspendUnsettled). Neither changes what the failure does.
	defer func() {
		if failure != nil {
			cause := CheckpointSuspendFailureCause(failure)
			m.suspendFailure = &suspendFailureRecord{SuspendOperationID: c.Source.SuspendOperationID, Cause: cause}
		}
	}()
	// This state also fences already-authorized guest requests waiting on mu.
	m.active.State = "suspending"
	if err = m.cancelGuestExec(); err != nil {
		return zero, checkpointSuspendFailure("pre_pause", err)
	}
	work, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(m.ctx, cancel)
	defer func() { stop(); cancel() }()
	timer.enter(SuspendStageCapturePrepare)
	capture, err := b.CaptureCheckpoint(work, c.CheckpointID, c.Compatibility)
	if err != nil {
		return zero, err
	}
	defer capture.Close()
	if !capture.Network.Equal(c.Network) {
		return zero, checkpointSuspendFailure("network", ErrRecoveryRequired)
	}
	timer.enter(SuspendStagePublish)
	manifest := checkpoint.Manifest{Network: c.Network, Version: 1, Kind: "execution", Durability: "local-only", SnapshotType: "full", CheckpointID: c.CheckpointID, Source: c.ManifestSource(), Compatibility: c.Compatibility, Resources: c.Resources, Artifacts: capture.Artifacts, CreatedAt: time.Now().UTC()}
	manifest, err = store.Publish(work, manifest, capture.Sources())
	if err != nil {
		return zero, checkpointSuspendFailure("publish", err)
	}
	// Publication does not release compute. Only exact owned process exit does.
	timer.enter(SuspendStageSourceExit)
	identity, err := b.CheckpointExit(work)
	if err != nil {
		return zero, checkpointSuspendFailure("exit", err)
	}
	proof := checkpoint.ExitProof{Runtime: identity, ExitedAt: time.Now().UTC()}
	proof.ReceiptSHA256 = snapshotHash(struct {
		Manifest string
		Runtime  checkpoint.RuntimeIdentity
		ExitedAt time.Time
	}{manifest.SHA256(), identity, proof.ExitedAt})
	timer.enter(SuspendStageReceipt)
	if _, err = store.RecordSourceExit(work, manifest.CheckpointID, manifest.SHA256(), proof); err != nil {
		return zero, checkpointSuspendFailure("exit", err)
	}
	if raw, e := j.read(c.Source.StartOperationID+".resume-intent.json", true); e == nil {
		var prior ResumeCommand
		if decode(raw, &prior) != nil || !prior.Valid() || prior.SHA256() != c.Source.StartCommandSHA256 {
			return zero, checkpointSuspendFailure("receipt", ErrRecoveryRequired)
		}
		if _, err = store.RecordResumeExit(work, prior.Manifest.CheckpointID, prior.ManifestSHA256, prior.ResumeIdentity(), proof); err != nil {
			return zero, checkpointSuspendFailure("receipt", err)
		}
		if err = j.write(c.Source.StartOperationID+".resume-exited.json", proof); err != nil {
			return zero, checkpointSuspendFailure("receipt", err)
		}
	} else if !os.IsNotExist(e) {
		return zero, checkpointSuspendFailure("receipt", e)
	}
	if raw, e := j.read(c.Source.StartOperationID+".transition-resume-intent.json", true); e == nil {
		var prior TransitionResumeCommand
		if decode(raw, &prior) != nil || !prior.Valid() || prior.SHA256() != c.Source.StartCommandSHA256 || prior.Identity.NodeGenerationSHA256 != c.Source.NodeGenerationSHA256 {
			return zero, checkpointSuspendFailure("receipt", ErrRecoveryRequired)
		}
		if _, err = store.RecordTransitionExit(work, prior.Manifest.CheckpointID, prior.ManifestSHA256, prior.ResumeIdentity(), proof); err != nil {
			return zero, checkpointSuspendFailure("receipt", err)
		}
		if err = j.write(c.Source.StartOperationID+".resume-exited.json", proof); err != nil {
			return zero, checkpointSuspendFailure("receipt", err)
		}
	} else if !os.IsNotExist(e) {
		return zero, checkpointSuspendFailure("receipt", e)
	}
	result := SuspendResult{Version: 1, Command: c, Manifest: manifest, SourceExit: proof, CompletedAt: time.Now().UTC()}
	if err = result.ValidateFor(c); err != nil {
		return zero, checkpointSuspendFailure("receipt", errors.Join(ErrRecoveryRequired, err))
	}
	if err = j.write(receiptName, result); err != nil {
		return zero, checkpointSuspendFailure("receipt", err)
	}
	m.active.State = "suspended"
	return result, nil
}

// Resume consumes a checkpoint once. A durable claim without a complete receipt
// is recovery-required, never permission to launch another VMM from old memory.
func (m *PersistentManager) Resume(ctx context.Context, c ResumeCommand) (ResumeResult, error) {
	return m.resume(ctx, c, CurrentCheckpointCompatibility)
}

// resume takes the host compatibility observer so that root tests without a
// KVM-capable x86 host can drive the real claim and backend admission path.
func (m *PersistentManager) resume(ctx context.Context, c ResumeCommand, observe func(context.Context, Profile) (checkpoint.Compatibility, error)) (out ResumeResult, failure error) {
	stage := "manager_validation"
	defer func() { failure = checkpointResumeFailure(stage, failure) }()
	m.mu.Lock()
	defer m.mu.Unlock()
	var zero ResumeResult
	if !c.Valid() {
		return zero, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if m.closed || m.ctx.Err() != nil {
		return zero, ErrRecoveryRequired
	}
	stage = "manager_profile"
	source := c.Manifest.Source
	if source.ProfileSHA256 != profileHash(m.p) || source.KernelSHA256 != m.p.Kernel.SHA256 || source.InitrdSHA256 != profileInitrdHash(m.p) || source.RootFSSHA256 != m.p.RootFS.SHA256 || source.DataDiskSHA256 != m.p.DataDisk.SHA256 || source.FirecrackerSHA256 != m.p.Firecracker.SHA256 || source.JailerSHA256 != m.p.Jailer.SHA256 {
		return zero, ErrProfileConflict
	}
	if c.ProfileSHA256 != profileHash(m.p) || c.Manifest.Resources != m.p.RuntimeShape() {
		return zero, ErrProfileConflict
	}
	stage = "manager_open"
	if m.lock == nil {
		if err := m.checkpointOpenLocked(ctx); err != nil {
			return zero, err
		}
	}
	stage = "manager_receipt"
	// SEC-90 slice 3: the journal is held by descriptor from here on.
	j, err := openCheckpointJournal(m.p.Workspace)
	if err != nil {
		return zero, err
	}
	defer j.Close()
	if err = j.ensure(); err != nil {
		return zero, err
	}
	name := c.Identity.OperationID + ".resumed.json"
	if raw, err := j.read(name, true); err == nil {
		var old ResumeResult
		if decode(raw, &old) != nil || old.ValidateFor(c) != nil {
			return zero, ErrProfileConflict
		}
		return old, nil
	} else if !os.IsNotExist(err) {
		return zero, err
	}
	stage = "manager_source"
	if m.active.State != "suspended" || m.active.OperationID != c.Manifest.Source.StartOperationID {
		return zero, ErrBusy
	}
	var suspended SuspendResult
	raw, err := j.read(c.Manifest.Source.SuspendOperationID+".suspended.json", true)
	if err != nil || decode(raw, &suspended) != nil || !suspended.ValidFor(suspended.Command) || suspended.Manifest.SHA256() != c.ManifestSHA256 {
		return zero, ErrRecoveryRequired
	}
	// Canceled attempts retain their generation and checkpoint. This slice
	// deliberately permits no replacement warm attempt after a durable fence.
	stage = "manager_projection"
	graph, err := readCheckpointSuccessorProjectionJ(ctx, j, m.p)
	if err != nil {
		return zero, err
	}
	// CKP-10 S2: a damage fence of this owner refuses every resume.
	if len(graph.aborts) != 0 || len(graph.damageFenced) != 0 {
		return zero, ErrRecoveryRequired
	}
	// A transition-consumed capture is never resumed again; only its settled
	// successor is an ordinary checkpoint.
	if _, consumed := graph.transitionOwners[c.Manifest.Source.SuspendOperationID]; consumed {
		return zero, ErrRecoveryRequired
	}
	stage = "manager_compatibility"
	current, err := observe(ctx, m.p)
	if err != nil {
		return zero, err
	}
	if current != c.CurrentCompatibility {
		return zero, ErrProfileConflict
	}
	stage = "manager_store"
	artifactRoot := filepath.Join(m.p.Workspace, "checkpoint-artifacts")
	store, err := m.openOwnedCheckpointStore()
	if err != nil {
		return zero, err
	}
	defer store.Close()
	// The source receipt and the independent ownership record must agree.
	stage = "manager_ownership"
	owner, err := store.Ownership(ctx, c.Manifest.CheckpointID, c.ManifestSHA256)
	if err != nil {
		return zero, err
	}
	if owner.SourceExit == nil || *owner.SourceExit != suspended.SourceExit {
		return zero, ErrRecoveryRequired
	}
	// A replacement attempt must name the exact local retired chain. The last
	// digest alone is insufficient if another signed field was substituted.
	if c.Version == 2 && (c.RetryOwnership == nil || snapshotHash(owner) != snapshotHash(*c.RetryOwnership)) {
		return zero, ErrRecoveryRequired
	}
	// A durable preclaim abort fences this exact operation permanently, even
	// when an old signed resume grant is replayed after cancellation.
	stage = "manager_fence"
	if err = checkpointResumeFenceIn(j, c.Identity.OperationID); err != nil {
		return zero, err
	}
	stage = "manager_claim"
	_, fresh, err := store.ClaimResume(ctx, c.Manifest.CheckpointID, c.ManifestSHA256, c.ResumeIdentity(), current)
	if err != nil {
		return zero, err
	}
	if !fresh {
		return zero, ErrRecoveryRequired
	}
	stage = "manager_intent"
	if err = j.write(c.Identity.OperationID+".resume-intent.json", c); err != nil {
		return zero, err
	}
	work, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(m.ctx, cancel)
	defer func() { stop(); cancel() }()
	status := PersistentStatus{Version: 1, Scope: "persistent_linux_runtime", OperationID: c.Identity.OperationID, CommandSHA256: c.SHA256(), ProfileSHA256: profileHash(m.p), NetworkMode: c.Manifest.Source.NetworkMode, RuntimeProfile: cloneRuntimeProfile(&c.Manifest.Resources), RuntimeProfileSHA256: c.Manifest.Resources.SHA256(), State: "resuming", StartedAt: time.Now().UTC()}
	stage = "backend_start"
	session, err := startCheckpointPersistentSession(work, m.p, c.Identity.OperationID, c.SHA256(), c.Manifest, artifactRoot, observe)
	if session != nil {
		m.session = session
		m.active = status
	}
	if err != nil {
		return zero, err
	}
	stage = "backend_contract"
	b, ok := session.(persistentCheckpointBackend)
	if !ok {
		return zero, ErrRecoveryRequired
	}
	stage = "manager_inspect"
	evidence, err := session.Inspect(work)
	if err != nil {
		return zero, err
	}
	stage = "runtime_identity"
	identity, err := b.CheckpointRuntimeIdentity(work)
	if err != nil {
		return zero, err
	}
	status.State = "running"
	status.Evidence = evidence
	status.GuestBootID = evidence.GuestBootID
	result := ResumeResult{Version: 1, Command: c, Status: status, Runtime: identity, CompletedAt: time.Now().UTC()}
	stage = "result_validation"
	if err = result.ValidateFor(c); err != nil {
		return zero, err
	}
	stage = "ownership_running"
	if _, err = store.RecordResumeRunning(work, c.Manifest.CheckpointID, c.ManifestSHA256, c.ResumeIdentity(), identity); err != nil {
		return zero, err
	}
	stage = "resume_receipt"
	if err = j.write(name, result); err != nil {
		return zero, err
	}
	m.active = status
	return result, nil
}

// transitionSuspendParent requires the exact running typed receipt and owner.
// Historical source generation remains in the parent manifest; the successor
// source is bound to the actual target incarnation that is being suspended.
func transitionSuspendParent(g checkpointProjection, c SuspendCommand) (TransitionResumeCommand, error) {
	prior, ok := g.transitionResumed[c.Source.StartOperationID]
	if !ok || !prior.ValidFor(prior.Command) {
		return TransitionResumeCommand{}, ErrRecoveryRequired
	}
	p := prior.Command
	s := c.Source
	owner, ok := g.transitionOwners[p.Manifest.Source.SuspendOperationID]
	if !ok || owner.Phase != "transition_running" || owner.Runtime == nil || *owner.Runtime != prior.Runtime || owner.Resume != p.ResumeIdentity() || owner.Transition.SHA256() != p.Proof.SHA256() || p.SHA256() != s.StartCommandSHA256 || p.Identity.MachineGeneration != s.Generation || p.Identity.AssignmentID != s.AssignmentID || p.Identity.AssignmentEpoch != s.AssignmentEpoch || p.Identity.NodeGenerationSHA256 != s.NodeGenerationSHA256 || p.Manifest.Source.MachineID != s.MachineID || p.Manifest.Source.ProjectID != s.ProjectID || p.Manifest.Source.NodeID != s.NodeID || p.Manifest.Source.DiskOwnerOperationID != s.DiskOwnerOperationID || p.TargetArtifactPolicyID != s.ArtifactPolicyID || p.CurrentCompatibility != c.Compatibility || p.Manifest.Resources != c.Resources {
		return TransitionResumeCommand{}, ErrRecoveryRequired
	}
	return p, nil
}
