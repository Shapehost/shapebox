package hostruntime

import (
	"context"
	"os"
	"path/filepath"

	"github.com/ccycv/agents-cloud/internal/checkpoint"
)

// VerifyTransitionCleanedCheckpointHistory is read-only terminal evidence for
// a workspace whose checkpoint lineage ended in a typed transition cleanup
// (PersistentManager.CleanupTransitionCheckpoint), never launch or artifact
// authority. It is the transition counterpart of
// VerifyCollectedCheckpointHistory, which refuses every transition record:
// the completed cleanup must be exactly the protected lineage
// (transitionCleanupMatches over the bound accounting projection), every
// runtime's resources and trees absent, no capture or retained disk left,
// and every pinned checkpoint transition-collected with its payload gone.
func VerifyTransitionCleanedCheckpointHistory(ctx context.Context, workspace string) (CheckpointDrainHistory, error) {
	var z CheckpointDrainHistory
	if ctx == nil {
		return z, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return z, err
	}
	if err := trusted(workspace, true); err != nil {
		return z, err
	}
	dir := filepath.Join(workspace, "checkpoint-transition-deletions")
	if err := trusted(dir, true); err != nil {
		return z, err
	}
	var result TransitionCleanupResult
	raw, err := readCheckpointCleanupFile(filepath.Join(dir, "completed.json"))
	if err != nil {
		return z, err
	}
	if decode(raw, &result) != nil || !result.ValidFor(result.Command) {
		return z, ErrRecoveryRequired
	}
	c := result.Command
	var intent TransitionCleanupCommand
	raw, err = readCheckpointCleanupFile(filepath.Join(dir, "intent.json"))
	if err != nil || decode(raw, &intent) != nil || intent.SHA256() != c.SHA256() {
		return z, ErrRecoveryRequired
	}
	if err = checkpointCleanupInventory(workspace, "checkpoint-transition-deletions", map[string]bool{"intent.json": true, "completed.json": true}); err != nil {
		return z, err
	}
	if len(c.Transitions) == 0 {
		return z, ErrRecoveryRequired
	}
	shape := c.Transitions[0].Resume.Manifest.Resources
	g, err := readCheckpointAccountingProjectionBound(ctx, workspace, c.ProfileSHA256, shape)
	if err != nil {
		return z, err
	}
	done, found, err := transitionCleanupCompletedAt(workspace, c.ProfileSHA256, g)
	if err != nil || !found || done.Command.SHA256() != c.SHA256() {
		return z, ErrRecoveryRequired
	}
	store, err := checkpoint.Open(filepath.Join(workspace, "checkpoint-artifacts"))
	if err != nil {
		return z, err
	}
	defer store.Close()
	for _, pin := range c.Checkpoints {
		receipt, collected, e := store.ReadTransitionCollectionMetadata(ctx, pin.CheckpointID, pin.ManifestSHA256)
		if e != nil || !collected || !receipt.Valid() {
			return z, ErrRecoveryRequired
		}
		if _, e = os.Lstat(filepath.Join(workspace, "checkpoint-artifacts", pin.CheckpointID)); !os.IsNotExist(e) {
			return z, ErrRecoveryRequired
		}
	}
	z = CheckpointDrainHistory{CheckpointResumed: map[string]bool{}, Unlaunched: map[string]string{}, Operations: map[string]CheckpointDrainedOperation{}, DiskOwnerOperationID: c.DiskOwnerOperationID, ProfileSHA256: c.ProfileSHA256}
	exitAt := func(id string) (proof checkpoint.ExitProof, ok bool) { proof, ok = g.exited[id]; return }
	for id, r := range g.resumed {
		z.CheckpointResumed[id] = true
		op := CheckpointDrainedOperation{CommandSHA256: r.Command.SHA256(), ProfileSHA256: c.ProfileSHA256, StartedAt: r.Status.StartedAt}
		if e, ok := exitAt(id); ok {
			if e.Runtime != r.Runtime || e.ExitedAt.Before(r.Status.StartedAt) {
				return z, ErrRecoveryRequired
			}
			op.ExitedAt = e.ExitedAt
		}
		z.Operations[id] = op
	}
	for id, r := range g.transitionResumed {
		z.CheckpointResumed[id] = true
		e, ok := exitAt(id)
		if !ok || e.Runtime != r.Runtime || e.ExitedAt.Before(r.Status.StartedAt) {
			return z, ErrRecoveryRequired
		}
		z.Operations[id] = CheckpointDrainedOperation{r.Command.SHA256(), c.ProfileSHA256, r.Status.StartedAt, e.ExitedAt}
	}
	for _, s := range g.suspended {
		src := s.Manifest.Source
		if _, ok := z.Operations[src.StartOperationID]; ok {
			continue
		}
		var started PersistentStatus
		startedPath := filepath.Join(workspace, "persistent", src.StartOperationID+".started.json")
		if _, e := os.Lstat(startedPath); os.IsNotExist(e) {
			// No start record survives: the source runtime is known only from
			// its suspend. drainedWorkspace validates every persistent record
			// that does exist against this operation.
			z.Operations[src.StartOperationID] = CheckpointDrainedOperation{CommandSHA256: src.StartCommandSHA256, ProfileSHA256: c.ProfileSHA256, ExitedAt: s.SourceExit.ExitedAt}
			continue
		} else if e != nil {
			return z, e
		}
		if err = trusted(filepath.Join(workspace, "persistent"), true); err != nil {
			return z, err
		}
		if err = execRead(filepath.Join(workspace, "persistent", src.StartOperationID+".started.json"), &started); err != nil {
			return z, err
		}
		if !started.ValidObservation() || !started.StartedSuccessfully() || started.OperationID != src.StartOperationID || started.CommandSHA256 != src.StartCommandSHA256 || started.ProfileSHA256 != c.ProfileSHA256 || s.SourceExit.ExitedAt.Before(started.StartedAt) {
			return z, ErrRecoveryRequired
		}
		z.Operations[src.StartOperationID] = CheckpointDrainedOperation{src.StartCommandSHA256, c.ProfileSHA256, started.StartedAt, s.SourceExit.ExitedAt}
	}
	for id, r := range g.resumeRetired {
		z.Unlaunched[id] = r.Command.Resume.SHA256()
	}
	for id, r := range g.transitionTerminated {
		if r.Command.Unacknowledged == nil {
			z.Unlaunched[id] = g.transitionResumes[id].SHA256()
		}
	}
	for id := range z.Operations {
		if err = persistentDeleteResourcesAbsent(id); err != nil {
			return z, err
		}
		if _, err = os.Lstat(filepath.Join(workspace, "persistent-disks", id)); !os.IsNotExist(err) {
			return z, ErrRecoveryRequired
		}
	}
	return z, ctx.Err()
}
