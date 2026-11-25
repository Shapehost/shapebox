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
func transitionCollectMatches(c TransitionCollectCommand, profile string, g checkpointProjection) bool {
	if !c.Valid() || c.Resume.Command.ProfileSHA256 != profile {
		return false
	}
	target, ok := g.suspended[c.Resume.Command.Manifest.Source.SuspendOperationID]
	if !ok || target.Manifest.SHA256() != c.Resume.Command.ManifestSHA256 {
		return false
	}
	resume, ok := g.transitionResumed[c.Resume.Command.Identity.OperationID]
	if !ok || resume.SHA256() != c.Resume.SHA256() {
		return false
	}
	successor, ok := g.suspended[c.Successor.Command.Source.SuspendOperationID]
	if !ok || snapshotHash(successor) != snapshotHash(c.Successor) {
		return false
	}
	exit, ok := g.exited[c.Resume.Command.Identity.OperationID]
	owner := g.transitionOwners[c.Resume.Command.Manifest.Source.SuspendOperationID]
	expected := c.ExpectedOwnership
	if owner.Phase == "transition_retired" {
		expected.Phase = "transition_retired"
		expected.Revision++
		expected.PriorDisposals = c.PriorDisposals
	}
	refs, complete := checkpointOwnerDisposalRefs(g, owner.PriorOwnership)
	return complete && sameDisposalReferences(refs, c.PriorDisposals) && ok && exit == c.Successor.SourceExit && owner.SHA256() == expected.SHA256()

}

func transitionCollectPaths(workspace, id string) (string, string) {
	dir := filepath.Join(workspace, "checkpoint-transition-collections")
	return filepath.Join(dir, id+".intent.json"), filepath.Join(dir, id+".completed.json")
}

func readTransitionCollected(ctx context.Context, p Profile, c TransitionCollectCommand) (TransitionCollectResult, bool, error) {
	var r TransitionCollectResult
	intent, completed := transitionCollectPaths(p.Workspace, c.Resume.Command.Manifest.CheckpointID)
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
	var prior TransitionCollectCommand
	if err != nil || decode(raw, &prior) != nil || prior.SHA256() != c.SHA256() {
		return r, false, ErrRecoveryRequired
	}
	store, err := checkpoint.Open(filepath.Join(p.Workspace, "checkpoint-artifacts"))
	if err != nil {
		return r, false, err
	}
	defer store.Close()
	collection, done, err := store.ReadTransitionCollectionMetadata(ctx, c.Resume.Command.Manifest.CheckpointID, c.Resume.Command.Manifest.SHA256())
	if err != nil || !done || snapshotHash(collection) != snapshotHash(r.Collection) {
		return r, false, ErrRecoveryRequired
	}
	if err = persistentDeletedAbsent(p.Workspace, c.Resume.Command.Identity.OperationID); err != nil {
		return r, false, err
	}
	if _, err = os.Lstat(filepath.Join(p.Workspace, "checkpoint-captures", c.Resume.Command.Manifest.CheckpointID)); !os.IsNotExist(err) {
		return r, false, ErrRecoveryRequired
	}
	return r, true, nil
}

func (m *PersistentManager) CollectTransitionCheckpoint(ctx context.Context, c TransitionCollectCommand) (TransitionCollectResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var z TransitionCollectResult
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
		m.lock, err = persistentProfileLock(m.p)
		if err != nil {
			return z, err
		}
	}
	g, err := readCheckpointAccountingProjection(ctx, m.p)
	if err != nil {
		return z, err
	}
	if !transitionCollectMatches(c, profileHash(m.p), g) {
		return z, ErrRecoveryRequired
	}
	if old, found, err := readTransitionCollected(ctx, m.p, c); err != nil || found {
		return old, err
	}
	// Exact durable exit plus absent kernel resources is required even when a
	// newer runtime is live. This operation never stops or adopts any process.
	id := c.Resume.Command.Identity.OperationID
	if err = persistentDeleteResourcesAbsent(id); err != nil {
		return z, err
	}
	dir, err := checkpointDirectory(m.p.Workspace, "checkpoint-transition-collections")
	if err != nil {
		return z, err
	}
	intent, _ := transitionCollectPaths(m.p.Workspace, c.Resume.Command.Manifest.CheckpointID)
	if raw, e := readCheckpointCleanupFile(intent); e == nil {
		var prior TransitionCollectCommand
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
	// A retired owner was retired by this collector before a crash, which
	// may also have unlinked part or all of its payload; a retirement replay
	// would refuse that payload. transitionCollectMatches bound the projected
	// owner to this command's exact retired form, and the store replays only
	// a collection intent or receipt naming that owner.
	owner := g.transitionOwners[c.Resume.Command.Manifest.Source.SuspendOperationID]
	if owner.Phase != "transition_retired" {
		if owner, err = store.RetireTransition(ctx, c.Resume.Command.Manifest.CheckpointID, c.Resume.Command.ManifestSHA256, c.Resume.Command.ResumeIdentity(), c.PriorDisposals, nil); err != nil {
			return z, err
		}
	}
	collection, err := store.CollectTransition(ctx, c.Resume.Command.Manifest.CheckpointID, c.Resume.Command.ManifestSHA256, owner.SHA256())
	if err != nil {
		return z, err
	}

	if err = checkpointRemoveCapture(ctx, m.p, c.Resume.Command.Manifest); err != nil {
		return z, err
	}
	if err = checkpointRemoveBacking(ctx, m.p, id, c.Resume.Command.Manifest); err != nil {
		return z, err
	}
	if err = checkpointRemoveRuntime(m.p, id); err != nil {
		return z, err
	}
	// CKP-18: the execution deadline is decided once, against the
	// completion stamp, before the durable receipt.
	completed, err := receiptCompletionTime(ctx, time.Time{})
	if err != nil {
		return z, err
	}
	z = TransitionCollectResult{Version: 1, Command: c, Collection: collection, CompletedAt: completed, ArtifactsRemoved: true, BackingRemoved: true}
	if !z.ValidFor(c) {
		return z, ErrRecoveryRequired
	}
	if err = writeExclusive(dir, c.Resume.Command.Manifest.CheckpointID+".completed.json", z); err != nil {
		return z, err
	}
	return z, nil
}

func transitionCollectedDisk(ctx context.Context, workspace, profile string, g checkpointProjection) (int64, map[string]bool, error) {
	collected := map[string]bool{}
	dir := filepath.Join(workspace, "checkpoint-transition-collections")
	if _, err := os.Lstat(dir); os.IsNotExist(err) {
		return 0, collected, nil
	}
	if err := trusted(dir, true); err != nil {
		return 0, nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) > 2048 {
		return 0, nil, ErrRecoveryRequired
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
			return 0, nil, ErrRecoveryRequired
		}
		raw, err := readCheckpointCleanupFile(filepath.Join(dir, name))
		if err != nil {
			return 0, nil, err
		}
		var command TransitionCollectCommand
		if completed {
			var result TransitionCollectResult
			if decode(raw, &result) != nil || !result.ValidFor(result.Command) {
				return 0, nil, ErrRecoveryRequired
			}
			command = result.Command
		} else if decode(raw, &command) != nil {
			return 0, nil, ErrRecoveryRequired
		}
		if command.Resume.Command.Manifest.CheckpointID != id || !transitionCollectMatches(command, profile, g) {
			return 0, nil, ErrRecoveryRequired
		}
		if completed {
			if _, found, err := readTransitionCollected(ctx, Profile{Workspace: workspace}, command); err != nil || !found {
				return 0, nil, ErrRecoveryRequired
			}
			shape := command.Resume.Command.Manifest.Resources
			released += 3 * (shape.MemoryMiB + shape.DiskMiB + 64)
			collected[id] = true
		}
	}
	return released, collected, nil
}
