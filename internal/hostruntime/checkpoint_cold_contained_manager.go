package hostruntime

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"time"
)

func coldContainedOwnership(p Profile, c CheckpointColdRecoveryCommand) (PersistentOwnership, PersistentContainment, error) {
	return coldContainedOwnershipBound(p.Workspace, profileHash(p), c)
}
func coldContainedOwnershipBound(workspace, profile string, c CheckpointColdRecoveryCommand) (PersistentOwnership, PersistentContainment, error) {
	var empty PersistentOwnership
	var launch PersistentContainment
	if e := coldContainedWorkspaceInventory(workspace); e != nil {
		return empty, launch, e
	}
	if e := verifyColdPreparedMetadata(workspace, c, profile); e != nil {
		return empty, launch, e
	}
	prepared, e := readPersistentPrepared(workspace, c.Identity.OperationID)
	if e != nil {
		return empty, launch, e
	}
	launch, e = readPersistentContainment(workspace, prepared)
	if e != nil || !launch.ValidFor(prepared) || prepared.CommandSHA256 != c.SHA256() || prepared.ProfileSHA256 != profile {
		return empty, launch, ErrRecoveryRequired
	}
	allocation, e := readColdAllocationMetadata(workspace, c, profile)
	if e != nil || len(allocation.Files) != 2 || allocation.Allocation.Directories[1] != prepared.Work || allocation.Allocation.Directories[5] != prepared.Jail {
		return empty, launch, ErrRecoveryRequired
	}
	for _, file := range allocation.Files {
		if file.Name == "root.ext4" && (file.Object != prepared.RootDisk || file.Artifact.Bytes != prepared.RootSize) {
			return empty, launch, ErrRecoveryRequired
		}
		if file.Name == "data.ext4" && (file.Object != prepared.DataDisk || file.Artifact.Bytes != prepared.DataSize) {
			return empty, launch, ErrRecoveryRequired
		}
	}
	var intent PersistentStatus
	if e = execRead(filepath.Join(workspace, "persistent", c.Identity.OperationID+".intent.json"), &intent); e != nil || intent.State != "starting" || intent.CommandSHA256 != c.SHA256() || intent.ProfileSHA256 != profile || intent.OperationID != c.Identity.OperationID {
		return empty, launch, ErrRecoveryRequired
	}
	for _, family := range []string{"persistent-shutdown", "persistent-restarts", "persistent-deletions", "persistent-checkpoints", "checkpoint-cold-disposal"} {
		if _, e = os.Lstat(filepath.Join(workspace, family)); !os.IsNotExist(e) {
			return empty, launch, ErrRecoveryRequired
		}
	}
	if e = checkpointCleanupInventory(workspace, "checkpoint-cold-recovery", coldAllocationNames()); e != nil {
		return empty, launch, e
	}
	if e = checkpointCleanupInventory(workspace, "checkpoint-cold-contained-recovery", containedRecoveryNames()); e != nil {
		return empty, launch, e
	}
	if e = checkpointCleanupInventory(workspace, "persistent", map[string]bool{c.Identity.OperationID + ".intent.json": true}); e != nil {
		return empty, launch, e
	}
	if e = checkpointCleanupInventory(workspace, "persistent-ownership", map[string]bool{c.Identity.OperationID + ".prepared.json": true, c.Identity.OperationID + ".containment.json": true}); e != nil {
		return empty, launch, e
	}
	return prepared, launch, nil
}

func (f *PersistentFleet) RecoverCheckpointColdContained(ctx context.Context, c CheckpointColdContainedRecoveryCommand) (CheckpointColdContainedRecoveryResult, error) {
	return f.recoverCheckpointColdContained(ctx, c, validateContainedResources, terminateContainedResources)
}

// RecoverCheckpointColdContainedReceipt is RecoverCheckpointColdContained
// with its replay marker (CKP-100).
func (f *PersistentFleet) RecoverCheckpointColdContainedReceipt(ctx context.Context, c CheckpointColdContainedRecoveryCommand) (ExecutedReceipt[CheckpointColdContainedRecoveryResult], error) {
	return f.recoverCheckpointColdContainedReceipt(ctx, c, validateContainedResources, terminateContainedResources, nil)
}
func (f *PersistentFleet) recoverCheckpointColdContained(ctx context.Context, c CheckpointColdContainedRecoveryCommand, validate func(context.Context, Profile, PersistentOwnership, PersistentContainment) error, drain func(context.Context, Profile, PersistentOwnership, PersistentContainment, string) (coldContainedDrainProof, error)) (CheckpointColdContainedRecoveryResult, error) {
	out, e := f.recoverCheckpointColdContainedReceipt(ctx, c, validate, drain, nil)
	return out.Result, e
}
func (f *PersistentFleet) recoverCheckpointColdContainedReceipt(ctx context.Context, c CheckpointColdContainedRecoveryCommand, validate func(context.Context, Profile, PersistentOwnership, PersistentContainment) error, drain func(context.Context, Profile, PersistentOwnership, PersistentContainment, string) (coldContainedDrainProof, error), hook func(string) error) (ExecutedReceipt[CheckpointColdContainedRecoveryResult], error) {
	var z ExecutedReceipt[CheckpointColdContainedRecoveryResult]
	if !c.Valid() {
		return z, ErrInvalid
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	defer f.releaseIdle()
	if f.closed || ctx.Err() != nil {
		return z, ErrRecoveryRequired
	}
	source := c.Cold.Abort.Command.Resume.Manifest.Source
	old, entry, e := f.checkpointSourceLocked(source.StartOperationID, source.StartCommandSHA256, source.DiskOwnerOperationID)
	if e != nil {
		return z, e
	}
	if f.checkpointActivities[entry.Owner] != nil {
		return z, ErrBusy
	}
	old.mu.Lock()
	defer old.mu.Unlock()
	if e = old.checkpointAbortLock(ctx); e != nil {
		return z, e
	}
	g, e := readCheckpointProjection(ctx, old.p)
	if e != nil {
		return z, e
	}
	if snapshotHash(g.aborted[c.Cold.Abort.Command.Resume.Identity.OperationID]) != snapshotHash(c.Cold.Abort) || g.coldClaims[c.Cold.Abort.Command.Resume.Identity.OperationID].SHA256() != c.Cold.SHA256() || len(g.coldDisposals) != 0 || len(g.coldLaunchRecoveries) != 0 {
		return z, ErrRecoveryRequired
	}
	id := c.Cold.Identity.OperationID
	if prior, ok := g.coldContainedRecoveries[id]; ok && prior.SHA256() != c.SHA256() {
		return z, ErrRecoveryRequired
	}
	entries, e := f.entries()
	if e != nil {
		return z, e
	}
	target, ok := entries[id]
	if !ok || target.Owner != id || target.CommandSHA256 != c.Cold.SHA256() {
		return z, ErrRecoveryRequired
	}
	p := f.publicationAbortProfile(target)
	m := f.managers[id]
	if m != nil {
		m.mu.Lock()
		defer m.mu.Unlock()
	}
	if m == nil || m.lock == nil {
		lock, err := persistentProfileLock(p)
		if err != nil {
			return z, err
		}
		defer lock.Close()
	}
	completed, found, e := readColdResult(p, c.Cold)
	if e != nil {
		return z, e
	}
	if found {
		if len(g.coldContainedRecoveries) != 0 {
			return z, ErrRecoveryRequired
		}
		if e = ctx.Err(); e != nil {
			return z, e
		}
		if e = writeColdRecoveryExact(filepath.Join(old.p.Workspace, "persistent-checkpoints"), c.Cold.Abort.Command.Resume.Identity.OperationID+".cold-completed.json", completed); e != nil {
			return z, e
		}
		return z, ErrRecoveryRequired
	}
	if m != nil && (m.session != nil || m.guestExecPending()) {
		return z, ErrBusy
	}
	if len(g.coldCompleted) != 0 {
		return z, ErrRecoveryRequired
	}
	if prior, ok := g.coldContainedRecovered[id]; ok {
		if !prior.ValidFor(c) {
			return z, ErrRecoveryRequired
		}
		// CKP-100: this helper's own published receipt for the same command.
		return replayedReceipt(prior), verifyColdContainedRecoveredTarget(old.p.Workspace, prior)
	}
	prepared, attestation, e := coldContainedOwnership(p, c.Cold)
	if e != nil {
		return z, e
	}
	if prepared.BootID != c.Cold.Abort.Command.Resume.Manifest.Compatibility.HostBootID {
		return z, ErrRecoveryRequired
	}
	dir := filepath.Join(p.Workspace, "checkpoint-cold-contained-recovery")
	var proof coldContainedDrainProof
	raw, e := readCheckpointCleanupFile(filepath.Join(dir, "drained.json"))
	replay := e == nil
	if e != nil && !os.IsNotExist(e) {
		return z, e
	}
	if replay {
		if decode(raw, &proof) != nil || proof.Version != 1 || proof.CommandSHA256 != c.SHA256() || snapshotHash(proof.Prepared) != snapshotHash(prepared) || proof.Containment != attestation || !ownershipTime(proof.DrainedAt) || proof.DrainedAt.Before(c.IssuedAt) {
			return z, ErrRecoveryRequired
		}
		if _, ok := g.coldContainedRecoveries[id]; !ok {
			return z, ErrRecoveryRequired
		}
		if e = verifyContainedProofRecords(p.Workspace, c.SHA256(), proof); e != nil {
			return z, e
		}
		if e = verifyContainedHelperDead(prepared); e != nil {
			return z, e
		}
		if e = persistentDeleteResourcesAbsent(id); e != nil {
			return z, e
		}
	} else {
		if e = inspectColdContainedFiles(p, c, prepared); e != nil {
			return z, e
		}
		if _, emptyErr := os.Lstat(filepath.Join(dir, "empty.json")); os.IsNotExist(emptyErr) {
			if e = validate(ctx, p, prepared, attestation); e != nil {
				return z, e
			}
		} else if emptyErr != nil {
			return z, emptyErr
		} else if _, ok := g.coldContainedRecoveries[id]; !ok {
			return z, ErrRecoveryRequired
		}
		if e = ctx.Err(); e != nil {
			return z, e
		}
		if e = writeColdRecoveryExact(filepath.Join(old.p.Workspace, "persistent-checkpoints"), id+".cold-contained-recovery-intent.json", c); e != nil {
			return z, e
		}
		if e = writeColdRecoveryExact(dir, "intent.json", c); e != nil {
			return z, e
		}
		if proof, e = drain(ctx, p, prepared, attestation, c.SHA256()); e != nil {
			return z, e
		}
		if e = ctx.Err(); e != nil {
			return z, e
		}

		if e = writeColdRecoveryExact(dir, "drained.json", proof); e != nil {
			return z, e
		}
	}
	if e = removeColdContainedFiles(ctx, p, c, prepared); e != nil {
		return z, e
	}
	if e = persistentDeletedAbsent(p.Workspace, id); e != nil {
		return z, e
	}
	if e = receiptHook(hook, "before_completion_time"); e != nil {
		return z, e
	}
	// CKP-18: the deadline is decided once, against the completion stamp,
	// before the durable receipt; no context check follows the stamp.
	stamped, e := receiptCompletionTime(ctx, time.Time{})
	if e != nil {
		return z, e
	}
	hash, _ := prepared.SHA256()
	r := CheckpointColdContainedRecoveryResult{Version: 1, Command: c, FenceSHA256: c.FenceSHA256(), ColdCommandSHA256: c.Cold.SHA256(), TargetProfileSHA256: profileHash(p), PreparedSHA256: hash, ContainmentSHA256: attestation.SHA256(), Cgroup: prepared.Cgroup, KillRequestedAt: proof.KillRequestedAt, DrainedAt: proof.DrainedAt, KillIssued: true, HelperExited: true, HostBootID: prepared.BootID, Helper: prepared.Helper, ResourcesRemoved: true, ArtifactsRemoved: true, CompletedAt: stamped}
	out := freshReceipt(r)
	raw, e = readCheckpointCleanupFile(filepath.Join(dir, "receipt.json"))
	if e == nil {
		var prior CheckpointColdContainedRecoveryResult
		if decode(raw, &prior) != nil || !prior.ValidFor(c) {
			return z, ErrRecoveryRequired
		}
		normalized := prior
		normalized.CompletedAt = r.CompletedAt
		if snapshotHash(normalized) != snapshotHash(r) || prior.CompletedAt.Before(proof.DrainedAt) {
			return z, ErrRecoveryRequired
		}
		// CKP-100: the target receipt of an earlier call for this command
		// is published unchanged, so it is a replay.
		out = replayedReceipt(prior)
	} else if !os.IsNotExist(e) {
		return z, e
	}
	if !out.Result.ValidFor(c) {
		return z, ErrRecoveryRequired
	}
	if e = receiptHook(hook, "completion_stamped"); e != nil {
		return z, e
	}
	if e = writeColdRecoveryExact(dir, "receipt.json", out.Result); e != nil {
		return z, e
	}
	if e = writeColdRecoveryExact(filepath.Join(old.p.Workspace, "persistent-checkpoints"), id+".cold-contained-recovered.json", out.Result); e != nil {
		return z, e
	}
	if e = receiptHook(hook, "receipt_published"); e != nil {
		return z, e
	}
	return out, nil
}

func verifyColdContainedRecoveredTarget(sourceWorkspace string, r CheckpointColdContainedRecoveryResult) error {
	if !r.ValidFor(r.Command) {
		return ErrRecoveryRequired
	}
	target := filepath.Join(filepath.Dir(sourceWorkspace), r.Command.Cold.Identity.OperationID)
	if e := trusted(target, true); e != nil {
		return e
	}
	if e := coldDiskFamilyOnly(target, r.Command.Cold.Identity.OperationID); e != nil {
		return e
	}
	if e := persistentDeletedAbsent(target, r.Command.Cold.Identity.OperationID); e != nil {
		return e
	}
	if e := checkpointCleanupInventory(target, "checkpoint-cold-recovery", coldAllocationNames()); e != nil {
		return e
	}
	if e := checkpointCleanupInventory(target, "checkpoint-cold-contained-recovery", containedRecoveryNames()); e != nil {
		return e
	}
	var proof coldContainedDrainProof
	raw, e := readCheckpointCleanupFile(filepath.Join(target, "checkpoint-cold-contained-recovery", "drained.json"))
	if e != nil || decode(raw, &proof) != nil || proof.Version != 1 || proof.CommandSHA256 != r.Command.SHA256() || proof.Prepared.Validate() != nil || !proof.Containment.ValidFor(proof.Prepared) {
		return ErrRecoveryRequired
	}
	prepared, attestation, err := coldContainedOwnershipBound(target, r.TargetProfileSHA256, r.Command.Cold)
	if err != nil || snapshotHash(prepared) != snapshotHash(proof.Prepared) || attestation != proof.Containment {
		return ErrRecoveryRequired
	}
	var fence CheckpointColdContainedRecoveryCommand
	raw, e = readCheckpointCleanupFile(filepath.Join(target, "checkpoint-cold-contained-recovery", "intent.json"))
	if e != nil || decode(raw, &fence) != nil || fence.SHA256() != r.Command.SHA256() {
		return ErrRecoveryRequired
	}
	hash, _ := proof.Prepared.SHA256()
	if hash != r.PreparedSHA256 || proof.Containment.SHA256() != r.ContainmentSHA256 || proof.Prepared.ProfileSHA256 != r.TargetProfileSHA256 || proof.Prepared.CommandSHA256 != r.ColdCommandSHA256 || proof.Prepared.Helper != r.Helper || proof.Prepared.Cgroup != r.Cgroup || proof.KillRequestedAt != r.KillRequestedAt || proof.DrainedAt != r.DrainedAt || proof.Prepared.BootID != r.HostBootID || !ownershipTime(proof.DrainedAt) || proof.DrainedAt.After(r.CompletedAt) {
		return ErrRecoveryRequired
	}
	if e = verifyContainedProofRecords(target, r.Command.SHA256(), proof); e != nil {
		return e
	}
	if e = verifyContainedHelperDead(proof.Prepared); e != nil {
		return e
	}
	raw, e = readCheckpointCleanupFile(filepath.Join(target, "checkpoint-cold-contained-recovery", "receipt.json"))
	var receipt CheckpointColdContainedRecoveryResult
	if e != nil || decode(raw, &receipt) != nil || snapshotHash(receipt) != snapshotHash(r) {
		return ErrRecoveryRequired
	}
	return verifyColdContainedRemovalMetadata(target, r.Command, proof.Prepared)
}
func (f *PersistentFleet) LookupCheckpointColdContainedRecovery(ctx context.Context, c CheckpointColdContainedRecoveryCommand) (CheckpointColdContainedRecoveryResult, bool, error) {
	var z CheckpointColdContainedRecoveryResult
	if !c.Valid() {
		return z, false, ErrInvalid
	}
	if e := ctx.Err(); e != nil {
		return z, false, e
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	source := c.Cold.Abort.Command.Resume.Manifest.Source
	workspace := filepath.Join(f.dir, source.DiskOwnerOperationID)
	g, e := readCheckpointProjectionBound(ctx, workspace, source.ProfileSHA256, c.Cold.Abort.Command.Resume.Manifest.Resources)
	if e != nil {
		return z, false, e
	}
	r, ok := g.coldContainedRecovered[c.Cold.Identity.OperationID]
	if !ok {
		return z, false, nil
	}
	if !r.ValidFor(c) {
		return z, false, ErrRecoveryRequired
	}
	if e = verifyColdContainedRecoveredTarget(workspace, r); e != nil {
		return z, false, e
	}
	return r, true, nil
}
func VerifyRecoveredCheckpointColdContainedHistory(ctx context.Context, workspace string) (CheckpointColdContainedRecoveryResult, error) {
	var z CheckpointColdContainedRecoveryResult
	if e := trusted(workspace, true); e != nil {
		return z, e
	}
	raw, e := readCheckpointCleanupFile(filepath.Join(workspace, "checkpoint-cold-contained-recovery", "receipt.json"))
	if e != nil || decode(raw, &z) != nil || !z.ValidFor(z.Command) || filepath.Base(workspace) != z.Command.Cold.Identity.OperationID {
		return z, ErrRecoveryRequired
	}
	source := z.Command.Cold.Abort.Command.Resume.Manifest.Source
	old := filepath.Join(filepath.Dir(workspace), source.DiskOwnerOperationID)
	g, e := readCheckpointProjectionBound(ctx, old, source.ProfileSHA256, z.Command.Cold.Abort.Command.Resume.Manifest.Resources)
	if e != nil {
		return z, e
	}
	if snapshotHash(g.coldContainedRecovered[z.Command.Cold.Identity.OperationID]) != snapshotHash(z) {
		return z, ErrRecoveryRequired
	}
	if e = verifyColdContainedRecoveredTarget(old, z); e != nil {
		return z, e
	}
	return z, ctx.Err()
}

func containedRecoveryNames() map[string]bool {
	return map[string]bool{"intent.json": true, "kill-request.json": true, "kill-issued.json": true, "empty.json": true, "drained.json": true, "plan.json": true, "receipt.json": true}
}
func coldContainedWorkspaceInventory(workspace string) error {
	f, e := os.Open(workspace)
	if e != nil {
		return e
	}
	defer f.Close()
	names, e := f.Readdirnames(7)
	if e != nil && e != io.EOF {
		return e
	}
	if len(names) > 6 {
		return ErrRecoveryRequired
	}
	allowed := map[string]bool{"checkpoint-cold-recovery": true, "checkpoint-cold-contained-recovery": true, "persistent": true, "persistent-ownership": true, "persistent-disks": true}
	for _, n := range names {
		if !allowed[n] {
			return ErrRecoveryRequired
		}
		if e = trusted(filepath.Join(workspace, n), true); e != nil {
			return e
		}
	}
	return nil
}
