package hostruntime

import (
	"context"
	"github.com/ccycv/agents-cloud/internal/checkpoint"
	"io"
	"os"
	"path/filepath"
	"time"
)

func (m *PersistentManager) CleanupTransitionCheckpoint(ctx context.Context, c TransitionCleanupCommand) (TransitionCleanupResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var z TransitionCleanupResult
	if e := execRetirementLifecycleFence(m.p.Workspace); e != nil {
		return z, e
	}
	if !c.Valid() {
		return z, ErrInvalid
	}
	if e := ctx.Err(); e != nil {
		return z, e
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
	g, e := readCheckpointAccountingProjection(ctx, m.p)
	if e != nil {
		return z, e
	}
	if !transitionCleanupMatches(c, profileHash(m.p), g) {
		return z, ErrRecoveryRequired
	}
	if old, found, err := transitionCleanupCompleted(m.p, g); err != nil || found {
		if found && !old.ValidFor(c) {
			return z, ErrProfileConflict
		}
		return old, err
	}
	if m.closed {
		return z, ErrRecoveryRequired
	}
	if m.session != nil {
		if m.active.State != "suspended" && m.active.State != "stopped" && m.active.State != "checkpoint_exited" {
			return z, ErrBusy
		}
		if e = m.session.Stop(); e != nil {
			return z, e
		}
		m.session = nil
	}
	if m.lock == nil {
		m.lock, e = persistentProfileLock(m.p)
		if e != nil {
			return z, e
		}
	}
	dir, e := checkpointDirectory(m.p.Workspace, "checkpoint-transition-deletions")
	if e != nil {
		return z, e
	}
	if raw, err := readCheckpointCleanupFile(filepath.Join(dir, "intent.json")); err == nil {
		var old TransitionCleanupCommand
		if decode(raw, &old) != nil || old.SHA256() != c.SHA256() {
			return z, ErrProfileConflict
		}
	} else if !os.IsNotExist(err) {
		return z, err
	} else if err = writeExclusive(dir, "intent.json", c); err != nil {
		return z, err
	}
	store, e := checkpoint.Open(filepath.Join(m.p.Workspace, "checkpoint-artifacts"))
	if e != nil {
		return z, e
	}
	defer store.Close()
	byID := map[string]SuspendResult{}
	runtimes := map[string]bool{}
	for _, s := range g.suspended {
		byID[s.Manifest.CheckpointID] = s
		runtimes[s.Command.Source.StartOperationID] = true
	}
	for id := range g.resumes {
		if _, retired := g.resumeRetired[id]; !retired {
			runtimes[id] = true
		}
	}
	for id := range g.transitionResumed {
		runtimes[id] = true
	}
	for id, r := range g.transitionTerminated {
		if r.Command.Unacknowledged != nil {
			runtimes[id] = true
		}
	}
	runtimes[c.DiskOwnerOperationID] = true
	lineage, err := readRestartLineage(m.p.Workspace)
	if err != nil {
		return z, err
	}
	for id, phase := range lineage.Records {
		runtimes[id] = true
		runtimes[phase.Record.Spec.PreviousOperationID] = true
	}
	if e = checkpointCleanupInventory(m.p.Workspace, "persistent-disks", runtimes); e != nil {
		return z, e
	}
	captures := map[string]bool{}
	for _, pin := range c.Checkpoints {
		captures[pin.CheckpointID] = true
	}
	if e = checkpointCleanupInventory(m.p.Workspace, "checkpoint-captures", captures); e != nil {
		return z, e
	}
	for id := range runtimes {
		if e = persistentDeleteResourcesAbsent(id); e != nil {
			return z, e
		}
	}
	// Each collector retains a durable inode plan across partial removal. All
	// debt remains until this final receipt, irrespective of collector progress.
	for _, pin := range c.Checkpoints {
		s := byID[pin.CheckpointID]
		if owner, typed := g.transitionOwners[s.Command.Source.SuspendOperationID]; typed {
			refs, complete := checkpointOwnerDisposalRefs(g, owner.PriorOwnership)
			if !complete {
				return z, ErrRecoveryRequired
			}
			var current *checkpoint.ResumeRetirementDisposalReference
			if owner.AmbiguousRetirement != nil {
				result, found := g.transitionAmbiguousDisposed[owner.Resume.OperationID]
				if !found {
					return z, ErrRecoveryRequired
				}
				ref := result.StoreDisposal()
				current = &ref
			} else if owner.UnlaunchedRetirement != nil {
				result, found := g.transitionDisposed[owner.Resume.OperationID]
				if !found {
					return z, ErrRecoveryRequired
				}
				ref := result.StoreDisposal()
				current = &ref
			}
			// A retired owner was retired by K.2's collection or by this
			// cleanup before a crash, either of which may also have unlinked
			// its payload; a retirement replay would refuse that payload. It
			// must be exactly what that retirement wrote, and the store then
			// replays only a collection intent or receipt naming it.
			retired := owner
			if owner.Phase == "transition_retired" {
				if !sameDisposalReferences(owner.PriorDisposals, refs) || (owner.TransitionDisposal == nil) != (current == nil) || current != nil && *owner.TransitionDisposal != *current {
					return z, ErrRecoveryRequired
				}
			} else if retired, err = store.RetireTransition(ctx, pin.CheckpointID, pin.ManifestSHA256, owner.Resume, refs, current); err != nil {
				return z, err
			}
			if _, err = store.CollectTransition(ctx, pin.CheckpointID, pin.ManifestSHA256, retired.SHA256()); err != nil {
				return z, err
			}
		} else {
			refs, complete := checkpointOwnerDisposalRefs(g, g.owners[s.Command.Source.SuspendOperationID])
			if !complete {
				return z, ErrRecoveryRequired
			}
			if len(refs) > 0 {
				_, e = store.RetireAfterResumeDisposals(ctx, pin.CheckpointID, pin.ManifestSHA256, refs)
			} else {
				_, e = store.Retire(ctx, pin.CheckpointID, pin.ManifestSHA256)
			}
			if e != nil {
				_, owner, err := store.ReadOwnershipMetadata(ctx, pin.CheckpointID, pin.ManifestSHA256)
				if err != nil || owner.Phase != "retired" {
					return z, ErrRecoveryRequired
				}
			}
			if len(refs) > 0 {
				_, e = store.CollectAfterResumeDisposals(ctx, pin.CheckpointID, pin.ManifestSHA256, refs)
			} else {
				_, e = store.Collect(ctx, pin.CheckpointID, pin.ManifestSHA256)
			}
			if e != nil {
				return z, e
			}
		}
		if e = checkpointRemoveCapture(ctx, m.p, s.Manifest); e != nil {
			return z, e
		}
	}
	for id, r := range g.resumes {
		if _, retired := g.resumeRetired[id]; retired {
			if e = persistentDeletedAbsent(m.p.Workspace, id); e != nil {
				return z, e
			}
			continue
		}
		if e = checkpointRemoveBacking(ctx, m.p, id, r.Manifest); e != nil {
			return z, e
		}
	}
	for id, r := range g.transitionResumed {
		if e = checkpointRemoveBacking(ctx, m.p, id, r.Command.Manifest); e != nil {
			return z, e
		}
	}
	for id, r := range g.transitionTerminated {
		if r.Command.Unacknowledged != nil {
			if e = checkpointRemoveBacking(ctx, m.p, id, r.Command.Resume.Manifest); e != nil {
				return z, e
			}
		}
	}
	for id := range runtimes {
		if e = checkpointRemoveRuntime(m.p, id); e != nil {
			return z, e
		}
	}
	for _, pin := range c.Checkpoints {
		source := byID[pin.CheckpointID].Command.Source.SuspendOperationID
		if _, typed := g.transitionOwners[source]; typed {
			receipt, done, err := store.ReadTransitionCollectionMetadata(ctx, pin.CheckpointID, pin.ManifestSHA256)
			if err != nil || !done || !receipt.Valid() {
				return z, ErrRecoveryRequired
			}
		} else {
			receipt, done, err := store.ReadCollectionMetadata(ctx, pin.CheckpointID, pin.ManifestSHA256)
			if err != nil || !done || !receipt.Valid() || receipt.Integrity != nil {
				return z, ErrRecoveryRequired
			}
		}
	}
	// CKP-18: the execution deadline is decided once, against the
	// completion stamp, before the durable receipt.
	now, e := receiptCompletionTime(ctx, time.Time{})
	if e != nil {
		return TransitionCleanupResult{}, e
	}
	deleted := DeleteReceipt{Version: 1, Scope: "persistent_linux_delete", OriginalOperationID: c.StartOperationID, CommandSHA256: c.StartCommandSHA256, DeleteOperationID: c.OperationID, ProfileSHA256: c.ProfileSHA256, DeletedAt: now, RuntimeStopped: true, DisksRemoved: true}
	z = TransitionCleanupResult{Version: 1, Command: c, Deleted: deleted, CompletedAt: now, ArtifactsRemoved: true}
	if !z.ValidFor(c) {
		return TransitionCleanupResult{}, ErrRecoveryRequired
	}
	if e = writeExclusive(dir, "completed.json", z); e != nil {
		return TransitionCleanupResult{}, e
	}
	return z, nil
}

func transitionCleanupCompleted(p Profile, g checkpointProjection) (TransitionCleanupResult, bool, error) {
	return transitionCleanupCompletedAt(p.Workspace, profileHash(p), g)
}

// transitionCleanupCompletedAt is transitionCleanupCompleted for a workspace
// and profile digest (the read-only drain verifier has no Profile).
func transitionCleanupCompletedAt(workspace, profile string, g checkpointProjection) (TransitionCleanupResult, bool, error) {
	var z TransitionCleanupResult
	p := Profile{Workspace: workspace}
	dir := filepath.Join(p.Workspace, "checkpoint-transition-deletions")
	info, e := os.Lstat(dir)
	if os.IsNotExist(e) {
		return z, false, nil
	}
	if e != nil || !info.IsDir() || info.Mode().Perm() != 0700 || !ownedByCurrentUser(info) {
		return z, false, ErrRecoveryRequired
	}
	f, e := os.Open(dir)
	if e != nil {
		return z, false, e
	}
	names, e := f.Readdirnames(3)
	f.Close()
	if e != nil && e != io.EOF || len(names) > 2 {
		return z, false, ErrRecoveryRequired
	}
	for _, n := range names {
		if n != "intent.json" && n != "completed.json" {
			return z, false, ErrRecoveryRequired
		}
	}
	raw, e := readCheckpointCleanupFile(filepath.Join(dir, "completed.json"))
	if os.IsNotExist(e) {
		return z, false, nil
	}
	if e != nil {
		return z, false, e
	}
	if decode(raw, &z) != nil || !z.ValidFor(z.Command) || !transitionCleanupMatches(z.Command, profile, g) {
		return z, false, ErrRecoveryRequired
	}
	raw, e = readCheckpointCleanupFile(filepath.Join(dir, "intent.json"))
	var c TransitionCleanupCommand
	if e != nil || decode(raw, &c) != nil || c.SHA256() != z.Command.SHA256() {
		return z, false, ErrRecoveryRequired
	}
	runtimes := map[string]bool{c.DiskOwnerOperationID: true}
	for _, s := range g.suspended {
		runtimes[s.Manifest.Source.StartOperationID] = true
		if _, err := os.Lstat(filepath.Join(p.Workspace, "checkpoint-captures", s.Manifest.CheckpointID)); !os.IsNotExist(err) {
			return z, false, ErrRecoveryRequired
		}
	}
	for id := range g.resumed {
		runtimes[id] = true
	}
	for id := range g.transitionResumed {
		runtimes[id] = true
	}
	for id, r := range g.transitionTerminated {
		if r.Command.Unacknowledged != nil {
			runtimes[id] = true
		}
	}
	for id := range runtimes {
		if err := persistentDeletedAbsent(p.Workspace, id); err != nil {
			return z, false, err
		}
	}
	if err := checkpointCleanupInventory(p.Workspace, "persistent-disks", map[string]bool{}); err != nil {
		return z, false, err
	}
	if err := checkpointCleanupInventory(p.Workspace, "checkpoint-captures", map[string]bool{}); err != nil {
		return z, false, err
	}
	return z, true, nil
}
