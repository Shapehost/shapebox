package hostruntime

import (
	"context"
	"github.com/ccycv/agents-cloud/internal/checkpoint"
	"io"
	"os"
	"path/filepath"
	"time"
)

func coldTargetNoLaunch(workspace, id string) error {
	// Checked below the pinned workspace (SEC-90 slice 3).
	if !workspaceEntriesAbsent(workspace, "persistent", "persistent-ownership", "persistent-shutdown", "persistent-restarts", "persistent-deletions", "persistent-checkpoints") {
		return ErrRecoveryRequired
	}
	for _, n := range []string{"launch.json", "completed.json"} {
		if _, e := os.Lstat(filepath.Join(workspace, "checkpoint-cold-recovery", n)); !os.IsNotExist(e) {
			return ErrRecoveryRequired
		}
	}
	return persistentDeleteResourcesAbsent(id)
}
func coldTargetAbsent(workspace, id string) error {
	if e := coldTargetNoLaunch(workspace, id); e != nil {
		return e
	}
	if _, e := os.Lstat(filepath.Join(workspace, "persistent-disks", id)); !os.IsNotExist(e) {
		return ErrRecoveryRequired
	}
	return nil
}
func validateColdTargetMetadata(p Profile, c CheckpointColdRecoveryCommand) error {
	if e := coldTargetNoLaunch(p.Workspace, c.Identity.OperationID); e != nil {
		return e
	}
	if _, e := os.Lstat(p.Workspace); os.IsNotExist(e) {
		return nil
	} else if e != nil {
		return e
	}
	if e := trusted(p.Workspace, true); e != nil {
		return e
	}
	// No running-runtime family is silently ignored in a no-launch proof.
	f, e := os.Open(p.Workspace)
	if e != nil {
		return e
	}
	names, e := f.Readdirnames(5)
	f.Close()
	if e != nil && e != io.EOF {
		return e
	}
	if len(names) > 3 {
		return ErrRecoveryRequired
	}
	for _, n := range names {
		if n != "checkpoint-cold-recovery" && n != "persistent-disks" && n != "checkpoint-cold-disposal" {
			return ErrRecoveryRequired
		}
	}
	if e := coldDiskFamilyOnly(p.Workspace, c.Identity.OperationID); e != nil {
		return e
	}
	if e := checkpointCleanupInventory(p.Workspace, "checkpoint-cold-recovery", coldAllocationNames()); e != nil {
		return e
	}
	if e := checkpointCleanupInventory(p.Workspace, "checkpoint-cold-disposal", map[string]bool{"plan.json": true, "receipt.json": true}); e != nil {
		return e
	}
	raw, e := readCheckpointCleanupFile(filepath.Join(p.Workspace, "checkpoint-cold-recovery", "intent.json"))
	if os.IsNotExist(e) {
		if _, e = os.Lstat(filepath.Join(p.Workspace, "checkpoint-cold-recovery")); !os.IsNotExist(e) {
			return ErrRecoveryRequired
		}
		return coldTargetAbsent(p.Workspace, c.Identity.OperationID)
	}
	var intent CheckpointColdRecoveryCommand
	if e != nil || decode(raw, &intent) != nil || intent.SHA256() != c.SHA256() {
		return ErrRecoveryRequired
	}
	raw, e = readCheckpointCleanupFile(filepath.Join(p.Workspace, "checkpoint-cold-recovery", "prepared.json"))
	if e == nil {
		var prepared checkpointColdPrepared
		if decode(raw, &prepared) != nil || prepared.Version != 1 || prepared.CommandSHA256 != c.SHA256() || prepared.ProfileSHA256 != profileHash(p) {
			return ErrRecoveryRequired
		}
	} else if !os.IsNotExist(e) {
		return e
	}
	return nil
}
func (f *PersistentFleet) DisposeCheckpointCold(ctx context.Context, c CheckpointColdDisposalCommand) (CheckpointColdDisposalResult, error) {
	return f.disposeCheckpointCold(ctx, c, CurrentCheckpointCompatibility)
}

// DisposeCheckpointColdReceipt is DisposeCheckpointCold with its replay
// marker (CKP-100).
func (f *PersistentFleet) DisposeCheckpointColdReceipt(ctx context.Context, c CheckpointColdDisposalCommand) (ExecutedReceipt[CheckpointColdDisposalResult], error) {
	return f.disposeCheckpointColdReceipt(ctx, c, CurrentCheckpointCompatibility, nil)
}
func (f *PersistentFleet) disposeCheckpointCold(ctx context.Context, c CheckpointColdDisposalCommand, observe func(context.Context, Profile) (checkpoint.Compatibility, error)) (CheckpointColdDisposalResult, error) {
	out, e := f.disposeCheckpointColdReceipt(ctx, c, observe, nil)
	return out.Result, e
}
func (f *PersistentFleet) disposeCheckpointColdReceipt(ctx context.Context, c CheckpointColdDisposalCommand, observe func(context.Context, Profile) (checkpoint.Compatibility, error), hook func(string) error) (ExecutedReceipt[CheckpointColdDisposalResult], error) {
	var z ExecutedReceipt[CheckpointColdDisposalResult]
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
	// SEC-90 slice 3: the projection is read below the journal its records
	// are then written below.
	oj, e := openCheckpointJournal(old.p.Workspace)
	if e != nil {
		return z, e
	}
	defer oj.Close()
	g, e := readCheckpointProjectionIn(ctx, oj, old.p)
	if e != nil {
		return z, e
	}
	a, ok := g.aborted[c.Cold.Abort.Command.Resume.Identity.OperationID]
	if !ok || snapshotHash(a) != snapshotHash(c.Cold.Abort) || len(g.coldCompleted) != 0 || len(g.coldContainedRecoveries) != 0 {
		return z, ErrRecoveryRequired
	}
	if claim, ok := g.coldClaims[a.Command.Resume.Identity.OperationID]; ok && claim.SHA256() != c.Cold.SHA256() {
		return z, ErrRecoveryRequired
	}
	id := c.Cold.Identity.OperationID
	if prior, ok := g.coldDisposals[id]; ok && prior.SHA256() != c.SHA256() {
		return z, ErrRecoveryRequired
	}
	entries, e := f.entries()
	if e != nil {
		return z, e
	}
	target, allocated := entries[id]
	var p Profile
	targetPath := filepath.Join(f.dir, id)
	if allocated {
		if target.Owner != id || target.CommandSHA256 != c.Cold.SHA256() {
			return z, ErrProfileConflict
		}
		p = f.publicationAbortProfile(target)
		targetManager := f.managers[id]
		if targetManager != nil {
			targetManager.mu.Lock()
			defer targetManager.mu.Unlock()
		}
		if _, err := os.Lstat(targetPath); err == nil {
			if e = trusted(targetPath, true); e != nil {
				return z, e
			}
			if targetManager == nil || targetManager.lock == nil {
				lock, err := persistentProfileLock(p)
				if err != nil {
					return z, err
				}
				defer lock.Close()
			}
		} else if !os.IsNotExist(err) {
			return z, err
		}
		completed, found, err := readColdResult(p, c.Cold)
		if err != nil {
			return z, err
		}
		if found {
			// The dedicated cleanup grant permits publication of an already exact
			// successful receipt, never another launch. A subsequent lookup lets
			// the control plane resolve the completed-winner race normally.
			if len(g.coldDisposals) != 0 || g.coldClaims[c.Cold.Abort.Command.Resume.Identity.OperationID].SHA256() != c.Cold.SHA256() {
				return z, ErrRecoveryRequired
			}
			if e = ctx.Err(); e != nil {
				return z, e
			}
			if e = oj.write(c.Cold.Abort.Command.Resume.Identity.OperationID+".cold-completed.json", completed); e != nil {
				return z, e
			}
			return z, ErrRecoveryRequired
		}
		if targetManager != nil && (targetManager.session != nil || targetManager.guestExecPending()) {
			return z, ErrBusy
		}
		if e = validateColdTargetMetadata(p, c.Cold); e != nil {
			return z, e
		}
	} else {
		if _, e = os.Lstat(targetPath); !os.IsNotExist(e) {
			return z, ErrRecoveryRequired
		}
		if e = persistentDeleteResourcesAbsent(id); e != nil {
			return z, e
		}
	}
	if result, ok := g.coldDisposed[id]; ok {
		if !result.ValidFor(c) || result.TargetAllocated != allocated || (allocated && result.TargetProfileSHA256 != profileHash(p)) {
			return z, ErrRecoveryRequired
		}
		if e = verifyColdDisposedTarget(old.p.Workspace, result); e != nil {
			return z, e
		}
		// CKP-100: this helper's own published receipt for the same command.
		return replayedReceipt(result), nil
	}
	// Remove only this attempt's pending projections for source validation. Every
	// unrelated graph fact remains checked by the established preclaim proof.
	base := g
	base.coldClaims = nil
	base.coldCompleted = nil
	base.coldDisposals = nil
	base.coldDisposed = nil
	if _, e = checkpointPreclaimProof(ctx, old.p, a.Command.Resume, base, a.Command.Refusal.Integrity); e != nil {
		return z, e
	}
	current, e := observe(ctx, old.p)
	if e != nil {
		return z, e
	}
	expected := a.Command.Resume.Manifest.Compatibility
	if current.HostBootID != expected.HostBootID || current.HostID != expected.HostID || current.Architecture != expected.Architecture {
		return z, ErrRecoveryRequired
	}
	replay := false
	if allocated {
		if _, err := os.Lstat(filepath.Join(p.Workspace, "checkpoint-cold-disposal", "plan.json")); err == nil {
			replay = true
		} else if !os.IsNotExist(err) {
			return z, err
		}
		if e = inspectColdTargetFiles(p, c.Cold, replay); e != nil {
			return z, e
		}
	}
	if e = ctx.Err(); e != nil {
		return z, e
	}
	if _, ok := g.coldDisposals[id]; !ok {
		if e = oj.write(id+".cold-disposal-intent.json", c); e != nil {
			return z, e
		}
	}
	if allocated {
		if _, err := os.Lstat(filepath.Join(p.Workspace, "persistent-disks", id)); err == nil || replay {
			if e = removeColdDisposalFiles(ctx, p, c.Cold); e != nil {
				return z, e
			}
		} else if !os.IsNotExist(err) {
			return z, err
		}
	}
	if e = coldTargetAbsent(targetPath, id); e != nil {
		return z, e
	}
	if e = receiptHook(hook, "before_completion_time"); e != nil {
		return z, e
	}
	// CKP-18: the deadline is decided once, against the completion stamp,
	// before the durable receipt; no context check follows the stamp.
	completed, e := receiptCompletionTime(ctx, time.Time{})
	if e != nil {
		return z, e
	}
	r := CheckpointColdDisposalResult{Version: 1, Command: c, FenceSHA256: c.FenceSHA256(), ColdCommandSHA256: c.Cold.SHA256(), TargetAllocated: allocated, NoLaunchVerified: true, ArtifactsRemoved: true, CompletedAt: completed}
	if allocated {
		r.TargetProfileSHA256 = profileHash(p)
	}
	if !r.ValidFor(c) {
		return z, ErrRecoveryRequired
	}
	if e = receiptHook(hook, "completion_stamped"); e != nil {
		return z, e
	}
	out := freshReceipt(r)
	if allocated {
		if e = os.Mkdir(p.Workspace, 0700); e != nil && !os.IsExist(e) {
			return z, e
		}
		dir, err := checkpointDirectory(p.Workspace, "checkpoint-cold-disposal")
		if err != nil {
			return z, err
		}
		raw, err := readCheckpointCleanupFile(filepath.Join(dir, "receipt.json"))
		if err == nil {
			var prior CheckpointColdDisposalResult
			if decode(raw, &prior) != nil || !prior.ValidFor(c) || !prior.TargetAllocated || prior.TargetProfileSHA256 != profileHash(p) {
				return z, ErrRecoveryRequired
			}
			// CKP-100: the target receipt of an earlier call for this command
			// is published unchanged, so it is a replay.
			out = replayedReceipt(prior)
		} else if !os.IsNotExist(err) {
			return z, err
		} else if e = writeExclusive(dir, "receipt.json", r); e != nil {
			return z, e
		}
	}
	if e = oj.write(id+".cold-disposed.json", out.Result); e != nil {
		return z, e
	}
	if e = receiptHook(hook, "receipt_published"); e != nil {
		return z, e
	}
	return out, nil
}
func (f *PersistentFleet) LookupCheckpointColdDisposal(ctx context.Context, c CheckpointColdDisposalCommand) (CheckpointColdDisposalResult, bool, error) {
	var z CheckpointColdDisposalResult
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
	r, ok := g.coldDisposed[c.Cold.Identity.OperationID]
	if !ok {
		return z, false, nil
	}
	if !r.ValidFor(c) {
		return z, false, ErrRecoveryRequired
	}
	if e = verifyColdDisposedTarget(workspace, r); e != nil {
		return z, false, e
	}
	return r, true, nil
}
func verifyColdDisposedTarget(sourceWorkspace string, r CheckpointColdDisposalResult) error {
	if !r.ValidFor(r.Command) {
		return ErrRecoveryRequired
	}
	target := filepath.Join(filepath.Dir(sourceWorkspace), r.Command.Cold.Identity.OperationID)
	if !r.TargetAllocated {
		if _, e := os.Lstat(target); !os.IsNotExist(e) {
			return ErrRecoveryRequired
		}
	}
	if e := coldDiskFamilyOnly(target, r.Command.Cold.Identity.OperationID); e != nil {
		return e
	}
	if e := coldTargetAbsent(target, r.Command.Cold.Identity.OperationID); e != nil {
		return e
	}
	if r.TargetAllocated {
		if e := trusted(target, true); e != nil {
			return e
		}
		if e := checkpointCleanupInventory(target, "checkpoint-cold-recovery", coldAllocationNames()); e != nil {
			return e
		}
		if e := checkpointCleanupInventory(target, "checkpoint-cold-disposal", map[string]bool{"plan.json": true, "receipt.json": true}); e != nil {
			return e
		}
		if e := verifyDisposedColdMetadata(target, r); e != nil {
			return e
		}
		raw, e := readCheckpointCleanupFile(filepath.Join(target, "checkpoint-cold-disposal", "receipt.json"))
		var receipt CheckpointColdDisposalResult
		if e != nil || decode(raw, &receipt) != nil || snapshotHash(receipt) != snapshotHash(r) {
			return ErrRecoveryRequired
		}
	}
	return nil
}

// VerifyDisposedCheckpointColdHistory proves an unlaunched, collected new owner;
// it does not imply a runtime exit or collection of the old source checkpoint.
func VerifyDisposedCheckpointColdHistory(ctx context.Context, workspace string) (CheckpointColdDisposalResult, error) {
	var z CheckpointColdDisposalResult
	if e := trusted(workspace, true); e != nil {
		return z, e
	}
	raw, e := readCheckpointCleanupFile(filepath.Join(workspace, "checkpoint-cold-disposal", "receipt.json"))
	if e != nil || decode(raw, &z) != nil || !z.ValidFor(z.Command) || !z.TargetAllocated || filepath.Base(workspace) != z.Command.Cold.Identity.OperationID {
		return CheckpointColdDisposalResult{}, ErrRecoveryRequired
	}
	source := z.Command.Cold.Abort.Command.Resume.Manifest.Source
	sourceWorkspace := filepath.Join(filepath.Dir(workspace), source.DiskOwnerOperationID)
	g, e := readCheckpointProjectionBound(ctx, sourceWorkspace, source.ProfileSHA256, z.Command.Cold.Abort.Command.Resume.Manifest.Resources)
	if e != nil {
		return CheckpointColdDisposalResult{}, e
	}
	if snapshotHash(g.coldDisposed[z.Command.Cold.Identity.OperationID]) != snapshotHash(z) {
		return CheckpointColdDisposalResult{}, ErrRecoveryRequired
	}
	if e = verifyColdDisposedTarget(sourceWorkspace, z); e != nil {
		return CheckpointColdDisposalResult{}, e
	}
	return z, ctx.Err()
}

func coldDiskFamilyOnly(workspace, id string) error {
	path := filepath.Join(workspace, "persistent-disks")
	if _, e := os.Lstat(path); os.IsNotExist(e) {
		return nil
	} else if e != nil {
		return e
	}
	if e := trusted(path, true); e != nil {
		return e
	}
	f, e := os.Open(path)
	if e != nil {
		return e
	}
	defer f.Close()
	names, e := f.Readdirnames(2)
	if e != nil && e != io.EOF {
		return e
	}
	if len(names) > 1 || (len(names) == 1 && names[0] != id) {
		return ErrRecoveryRequired
	}
	return nil
}

func verifyDisposedColdMetadata(target string, r CheckpointColdDisposalResult) error {
	c := r.Command.Cold
	dir := filepath.Join(target, "checkpoint-cold-recovery")
	raw, e := readCheckpointCleanupFile(filepath.Join(dir, "intent.json"))
	if os.IsNotExist(e) {
		if _, e = os.Lstat(dir); !os.IsNotExist(e) {
			return ErrRecoveryRequired
		}
		return nil
	}
	var intent CheckpointColdRecoveryCommand
	if e != nil || decode(raw, &intent) != nil || intent.SHA256() != c.SHA256() {
		return ErrRecoveryRequired
	}
	var allocation checkpointColdDirectoryAllocation
	raw, e = readCheckpointCleanupFile(filepath.Join(dir, "directories.json"))
	if os.IsNotExist(e) {
		entries, e := os.ReadDir(dir)
		if e != nil || len(entries) != 1 {
			return ErrRecoveryRequired
		}
		return nil
	}
	if e != nil || decode(raw, &allocation) != nil || allocation.Version != 1 || allocation.CommandSHA256 != c.SHA256() || allocation.ProfileSHA256 != r.TargetProfileSHA256 || len(allocation.Directories) != 6 {
		return ErrRecoveryRequired
	}
	for _, o := range allocation.Directories {
		if !o.Valid() {
			return ErrRecoveryRequired
		}
	}
	expected := coldDisposalPlan{Version: 1, CommandSHA256: c.SHA256(), Allocation: allocation}
	for _, item := range []struct {
		name     string
		artifact checkpoint.Artifact
	}{{checkpoint.RootFileName, c.Abort.Command.Resume.Manifest.Artifacts.Root}, {checkpoint.DataFileName, c.Abort.Command.Resume.Manifest.Artifacts.Data}} {
		raw, e = readCheckpointCleanupFile(filepath.Join(dir, item.name+".create.json"))
		if os.IsNotExist(e) {
			if _, e = os.Lstat(filepath.Join(dir, item.name+".created.json")); !os.IsNotExist(e) {
				return ErrRecoveryRequired
			}
			continue
		}
		var creation checkpointColdFileAllocation
		if e != nil || decode(raw, &creation) != nil || creation.Version != 1 || creation.UID != 0 || creation.CommandSHA256 != c.SHA256() || creation.ProfileSHA256 != r.TargetProfileSHA256 || creation.Name != item.name || creation.Artifact != item.artifact || creation.Object != (ObjectIdentity{}) {
			return ErrRecoveryRequired
		}
		raw, e = readCheckpointCleanupFile(filepath.Join(dir, item.name+".created.json"))
		if os.IsNotExist(e) {
			continue
		}
		var created checkpointColdFileAllocation
		if e != nil || decode(raw, &created) != nil || !created.Object.Valid() {
			return ErrRecoveryRequired
		}
		normalized := created
		normalized.Object = ObjectIdentity{}
		if normalized != creation {
			return ErrRecoveryRequired
		}
		expected.Files = append(expected.Files, created)
	}
	raw, e = readCheckpointCleanupFile(filepath.Join(target, "checkpoint-cold-disposal", "plan.json"))
	var plan coldDisposalPlan
	if e != nil || decode(raw, &plan) != nil || snapshotHash(plan) != snapshotHash(expected) {
		return ErrRecoveryRequired
	}
	raw, e = readCheckpointCleanupFile(filepath.Join(dir, "prepared.json"))
	if e == nil {
		var prepared checkpointColdPrepared
		if decode(raw, &prepared) != nil || prepared.Version != 1 || prepared.CommandSHA256 != c.SHA256() || prepared.ProfileSHA256 != r.TargetProfileSHA256 || len(expected.Files) != 2 {
			return ErrRecoveryRequired
		}
		for i, f := range expected.Files {
			seal := prepared.Disks.Root
			if i == 1 {
				seal = prepared.Disks.Data
			}
			if seal.Device != f.Object.Device || seal.Inode != f.Object.Inode || seal.Bytes != f.Artifact.Bytes || seal.SHA256 != f.Artifact.SHA256 {
				return ErrRecoveryRequired
			}
		}
	} else if !os.IsNotExist(e) {
		return e
	}
	return nil
}
