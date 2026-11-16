package hostruntime

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ccycv/agents-cloud/internal/checkpoint"
)

// Collection authority describes a historical edge, never the current machine.
// Both exact terminal receipts must exist in the protected local lineage.
func checkpointCollectMatches(c CheckpointCollectCommand, profile string, g checkpointProjection) bool {
	if !c.Valid() || c.ProfileSHA256 != profile {
		return false
	}
	target, ok := g.suspended[c.Target.Command.Source.SuspendOperationID]
	if !ok || snapshotHash(target) != snapshotHash(c.Target) {
		return false
	}
	resume, ok := g.resumed[c.Resume.Command.Identity.OperationID]
	if !ok || snapshotHash(resume) != snapshotHash(c.Resume) {
		return false
	}
	successor, ok := g.suspended[c.Successor.Command.Source.SuspendOperationID]
	if !ok || snapshotHash(successor) != snapshotHash(c.Successor) {
		return false
	}
	exit, ok := g.exited[c.Resume.Command.Identity.OperationID]
	owner := g.owners[c.Target.Command.Source.SuspendOperationID]
	refs, complete := checkpointOwnerDisposalRefs(g, owner)
	return complete && sameDisposalReferences(refs, c.ResumeDisposals) && ok && exit == c.Successor.SourceExit && owner.ResumeExit != nil && *owner.ResumeExit == exit
}

func checkpointCollectPaths(workspace, id string) (string, string) {
	dir := filepath.Join(workspace, "checkpoint-collections")
	return filepath.Join(dir, id+".intent.json"), filepath.Join(dir, id+".completed.json")
}

func readCheckpointCollected(ctx context.Context, p Profile, c CheckpointCollectCommand) (CheckpointCollectResult, bool, error) {
	var r CheckpointCollectResult
	intent, completed := checkpointCollectPaths(p.Workspace, c.Target.Manifest.CheckpointID)
	raw, err := readCheckpointCleanupFile(completed)
	if os.IsNotExist(err) {
		return r, false, nil
	}
	if err != nil {
		return r, false, err
	}
	if decode(raw, &r) != nil || !r.ValidFor(c) {
		return r, false, ErrRecoveryRequired
	}
	raw, err = readCheckpointCleanupFile(intent)
	var prior CheckpointCollectCommand
	if err != nil || decode(raw, &prior) != nil || prior.SHA256() != c.SHA256() {
		return r, false, ErrRecoveryRequired
	}
	store, err := checkpoint.Open(filepath.Join(p.Workspace, "checkpoint-artifacts"))
	if err != nil {
		return r, false, err
	}
	defer store.Close()
	collection, done, err := store.ReadCollectionMetadata(ctx, c.Target.Manifest.CheckpointID, c.Target.Manifest.SHA256())
	if err != nil || !done || snapshotHash(collection) != snapshotHash(r.Collection) {
		return r, false, ErrRecoveryRequired
	}
	if err = persistentDeletedAbsent(p.Workspace, c.Resume.Command.Identity.OperationID); err != nil {
		return r, false, err
	}
	if _, err = os.Lstat(filepath.Join(p.Workspace, "checkpoint-captures", c.Target.Manifest.CheckpointID)); !os.IsNotExist(err) {
		return r, false, ErrRecoveryRequired
	}
	return r, true, nil
}

func (m *PersistentManager) CollectCheckpoint(ctx context.Context, c CheckpointCollectCommand) (CheckpointCollectResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var z CheckpointCollectResult
	if !c.Valid() {
		return z, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return z, err
	}
	if m.closed {
		return z, ErrRecoveryRequired
	}
	if m.lock == nil {
		var err error
		m.lock, err = persistentLock(m.p.Workspace)
		if err != nil {
			return z, err
		}
	}
	g, err := readCheckpointProjection(ctx, m.p)
	if err != nil {
		return z, err
	}
	if !checkpointCollectMatches(c, profileHash(m.p), g) {
		return z, ErrRecoveryRequired
	}
	if old, found, err := readCheckpointCollected(ctx, m.p, c); err != nil || found {
		return old, err
	}
	// Exact durable exit plus absent kernel resources is required even when a
	// newer runtime is live. This operation never stops or adopts any process.
	id := c.Resume.Command.Identity.OperationID
	if err = persistentDeleteResourcesAbsent(id); err != nil {
		return z, err
	}
	dir, err := checkpointDirectory(m.p.Workspace, "checkpoint-collections")
	if err != nil {
		return z, err
	}
	intent, _ := checkpointCollectPaths(m.p.Workspace, c.Target.Manifest.CheckpointID)
	if raw, e := readCheckpointCleanupFile(intent); e == nil {
		var prior CheckpointCollectCommand
		if decode(raw, &prior) != nil || prior.SHA256() != c.SHA256() {
			return z, ErrProfileConflict
		}
	} else if !os.IsNotExist(e) {
		return z, e
	} else if err = writeExclusive(dir, filepath.Base(intent), c); err != nil {
		return z, err
	}
	store, err := checkpoint.Open(filepath.Join(m.p.Workspace, "checkpoint-artifacts"))
	if err != nil {
		return z, err
	}
	defer store.Close()
	if len(c.ResumeDisposals) > 0 {
		_, err = store.RetireAfterResumeDisposals(ctx, c.Target.Manifest.CheckpointID, c.Target.Manifest.SHA256(), c.ResumeDisposals)
	} else {
		_, err = store.Retire(ctx, c.Target.Manifest.CheckpointID, c.Target.Manifest.SHA256())
	}
	if err != nil {
		_, owner, e := store.ReadOwnershipMetadata(ctx, c.Target.Manifest.CheckpointID, c.Target.Manifest.SHA256())
		if e != nil || owner.Phase != "retired" {
			return z, ErrRecoveryRequired
		}
	}
	var collection checkpoint.CollectionReceipt
	if len(c.ResumeDisposals) > 0 {
		collection, err = store.CollectAfterResumeDisposals(ctx, c.Target.Manifest.CheckpointID, c.Target.Manifest.SHA256(), c.ResumeDisposals)
	} else {
		collection, err = store.Collect(ctx, c.Target.Manifest.CheckpointID, c.Target.Manifest.SHA256())
	}
	if err != nil {
		return z, err
	}

	if err = checkpointRemoveCapture(ctx, m.p, c.Target.Manifest); err != nil {
		return z, err
	}
	if err = checkpointRemoveBacking(ctx, m.p, id, c.Target.Manifest); err != nil {
		return z, err
	}
	if err = checkpointRemoveRuntime(m.p, id); err != nil {
		return z, err
	}
	z = CheckpointCollectResult{Version: 1, Command: c, Collection: collection, CompletedAt: time.Now().UTC(), ArtifactsRemoved: true, BackingRemoved: true}
	if !z.ValidFor(c) {
		return z, ErrRecoveryRequired
	}
	if err = writeExclusive(dir, c.Target.Manifest.CheckpointID+".completed.json", z); err != nil {
		return z, err
	}
	return z, nil
}

func (m *PersistentManager) LookupCheckpointCollect(ctx context.Context, c CheckpointCollectCommand) (CheckpointCollectResult, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var z CheckpointCollectResult
	if !c.Valid() {
		return z, false, ErrInvalid
	}
	g, err := readCheckpointProjection(ctx, m.p)
	if err != nil {
		return z, false, err
	}
	if !checkpointCollectMatches(c, profileHash(m.p), g) {
		return z, false, ErrRecoveryRequired
	}
	return readCheckpointCollected(ctx, m.p, c)
}

func (f *PersistentFleet) CollectCheckpoint(ctx context.Context, c CheckpointCollectCommand) (CheckpointCollectResult, error) {
	var z CheckpointCollectResult
	if !c.Valid() {
		return z, ErrInvalid
	}
	f.mu.Lock()
	source := c.Successor.Manifest.Source
	m, v, err := f.checkpointSourceLocked(source.StartOperationID, source.StartCommandSHA256, c.DiskOwnerOperationID)
	if err != nil {
		f.mu.Unlock()
		return z, err
	}
	work, done, err := f.beginCheckpointLocked(ctx, v.Owner)
	f.mu.Unlock()
	if err != nil {
		return z, err
	}
	defer done()
	return m.CollectCheckpoint(work, c)
}

func (f *PersistentFleet) LookupCheckpointCollect(ctx context.Context, c CheckpointCollectCommand) (CheckpointCollectResult, bool, error) {
	var z CheckpointCollectResult
	if !c.Valid() {
		return z, false, ErrInvalid
	}
	f.mu.Lock()
	source := c.Successor.Manifest.Source
	m, v, err := f.checkpointSourceLocked(source.StartOperationID, source.StartCommandSHA256, c.DiskOwnerOperationID)
	if err == nil && f.checkpointActivities[v.Owner] != nil {
		err = ErrBusy
	}
	f.mu.Unlock()
	if err != nil {
		return z, false, err
	}
	return m.LookupCheckpointCollect(ctx, c)
}

// Completed historical collections release only their exact disk charge. An
// interrupted collection stays charged until its typed local receipt exists.
func checkpointCollectedDisk(ctx context.Context, workspace, profile string, g checkpointProjection) (int64, error) {
	dir := filepath.Join(workspace, "checkpoint-collections")
	if _, err := os.Lstat(dir); os.IsNotExist(err) {
		return 0, nil
	}
	if err := trusted(dir, true); err != nil {
		return 0, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) > 2048 {
		return 0, ErrRecoveryRequired
	}
	var released int64
	for _, entry := range entries {
		name := entry.Name()
		completed := strings.HasSuffix(name, ".completed.json")
		suffix := ".intent.json"
		if completed {
			suffix = ".completed.json"
		}
		id := strings.TrimSuffix(name, suffix)
		if !strings.HasSuffix(name, suffix) || !operationPattern.MatchString(id) {
			return 0, ErrRecoveryRequired
		}
		raw, err := readCheckpointCleanupFile(filepath.Join(dir, name))
		if err != nil {
			return 0, err
		}
		var c CheckpointCollectCommand
		if completed {
			var r CheckpointCollectResult
			if decode(raw, &r) != nil || !r.ValidFor(r.Command) {
				return 0, ErrRecoveryRequired
			}
			c = r.Command
		} else if decode(raw, &c) != nil {
			return 0, ErrRecoveryRequired
		}
		if c.Target.Manifest.CheckpointID != id || !checkpointCollectMatches(c, profile, g) {
			return 0, ErrRecoveryRequired
		}
		if completed {
			if _, found, err := readCheckpointCollected(ctx, Profile{Workspace: workspace}, c); err != nil || !found {
				return 0, ErrRecoveryRequired
			}
			shape := c.Target.Command.Resources
			released += 3 * (shape.MemoryMiB + shape.DiskMiB + 64)
		}
	}
	return released, nil
}
