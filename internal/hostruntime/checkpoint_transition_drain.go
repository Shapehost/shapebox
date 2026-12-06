package hostruntime

import (
	"context"
	"path/filepath"

	"github.com/ccycv/agents-cloud/internal/checkpoint"
)

// VerifyTransitionCleanedCheckpointHistory is read-only terminal evidence for
// a workspace whose checkpoint lineage ended in a typed transition cleanup
// (PersistentManager.CleanupTransitionCheckpoint), never launch or artifact
// authority. It is the transition counterpart of
// VerifyCollectedCheckpointHistory, which refuses every transition record.
//
// The installed drain skips every checkpoint family once this returns, so it
// must prove the whole family set terminal, not only the receipts:
//   - transitionCleanupCompletedAt (shared with the manager's replay): the
//     deletions directory holds exactly intent.json + completed.json for one
//     command, that command is exactly the protected lineage, every lineage
//     runtime's resources and disk tree are absent, and checkpoint-captures
//     and persistent-disks are empty;
//   - each pin's store receipt is the collection kind the cleanup wrote
//     (typed: transition collection; ordinary: collection without integrity);
//   - checkpoint-artifacts holds only those pins' metadata (no payload, no
//     staging, no unrelated record);
//   - every collection intent (ordinary and typed) has its verified completion;
//   - every quarantine family is empty and only expected cleanup plans remain;
//   - every source runtime has its exact start record.
func VerifyTransitionCleanedCheckpointHistory(ctx context.Context, workspace string) (CheckpointDrainHistory, error) {
	var z CheckpointDrainHistory
	if ctx == nil {
		return z, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return z, err
	}
	// First refusal; every later trusted() read of a descendant re-checks
	// this ancestor too.
	if err := trusted(workspace, true); err != nil {
		return z, err
	}
	// The command names the profile digest and runtime shape that bind the
	// projection; transitionCleanupCompletedAt then revalidates these bytes,
	// the intent and the directory against that projection.
	var result TransitionCleanupResult
	raw, err := readCheckpointCleanupFile(filepath.Join(workspace, "checkpoint-transition-deletions", "completed.json"))
	if err != nil {
		return z, err
	}
	if decode(raw, &result) != nil || !result.ValidFor(result.Command) || len(result.Command.Transitions) == 0 {
		return z, ErrRecoveryRequired
	}
	c := result.Command
	g, err := readCheckpointAccountingProjectionBound(ctx, workspace, c.ProfileSHA256, c.Transitions[0].Resume.Manifest.Resources)
	if err != nil {
		return z, err
	}
	done, found, err := transitionCleanupCompletedAt(workspace, c.ProfileSHA256, g)
	if err != nil || !found || snapshotHash(done) != snapshotHash(result) {
		return z, ErrRecoveryRequired
	}
	if err = transitionCleanedStoreTerminal(ctx, workspace, c, g); err != nil {
		return z, err
	}
	if err = transitionCleanedFamiliesTerminal(ctx, workspace, c.ProfileSHA256, g); err != nil {
		return z, err
	}
	z = CheckpointDrainHistory{CheckpointResumed: map[string]bool{}, Unlaunched: map[string]string{}, Operations: map[string]CheckpointDrainedOperation{}, DiskOwnerOperationID: c.DiskOwnerOperationID, ProfileSHA256: c.ProfileSHA256}
	// The exit checks below are implied today: transitionCleanupMatches binds
	// each typed owner's resume exit (and its runtime) to the projection's
	// exit proof, and an ordinary resumed runtime in a transition lineage needs
	// an earlier ordinary generation, which no fixture here has. They stay so
	// an operation is never built from a missing or earlier exit.
	for id, r := range g.resumed {
		z.CheckpointResumed[id] = true
		op := CheckpointDrainedOperation{CommandSHA256: r.Command.SHA256(), ProfileSHA256: c.ProfileSHA256, StartedAt: r.Status.StartedAt}
		if e, ok := g.exited[id]; ok {
			if e.Runtime != r.Runtime || e.ExitedAt.Before(r.Status.StartedAt) {
				return z, ErrRecoveryRequired
			}
			op.ExitedAt = e.ExitedAt
		}
		z.Operations[id] = op
	}
	for id, r := range g.transitionResumed {
		z.CheckpointResumed[id] = true
		e, ok := g.exited[id]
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
	// Every operation above is a lineage runtime whose resources and disk
	// tree transitionCleanupCompletedAt proved absent.
	return z, ctx.Err()
}

// transitionCleanedStoreTerminal proves each pin collected the way
// CleanupTransitionCheckpoint collects it, and that the store retains only
// those pins' metadata: a payload (pinned or not), staging directory or
// unrelated record means the store is not terminal.
func transitionCleanedStoreTerminal(ctx context.Context, workspace string, c TransitionCleanupCommand, g checkpointProjection) error {
	store, err := checkpoint.OpenReader(filepath.Join(workspace, "checkpoint-artifacts"))
	if err != nil {
		return err
	}
	defer store.Close()
	byID := map[string]SuspendResult{}
	for _, s := range g.suspended {
		byID[s.Manifest.CheckpointID] = s
	}
	names := map[string]bool{}
	for _, pin := range c.Checkpoints {
		s, ok := byID[pin.CheckpointID]
		if !ok {
			return ErrRecoveryRequired
		}
		// The manager's own post-condition. Today the bound projection already
		// refuses a pin whose payload is gone without a valid store receipt
		// (the store requires exact protected artifacts), so no look-alike
		// reaches this check alone; it stays so the drain never depends on
		// how accounting reads the store.
		owner, typed := g.transitionOwners[s.Command.Source.SuspendOperationID]
		if typed {
			receipt, collected, e := store.ReadTransitionCollectionMetadata(ctx, pin.CheckpointID, pin.ManifestSHA256)
			if e != nil || !collected || !receipt.Valid() {
				return ErrRecoveryRequired
			}
		} else {
			// An ordinary pin (an earlier generation) is collected without
			// integrity evidence, as the cleanup requires; not reachable with
			// the single-generation transition fixture.
			receipt, collected, e := store.ReadCollectionMetadata(ctx, pin.CheckpointID, pin.ManifestSHA256)
			if e != nil || !collected || !receipt.Valid() || receipt.Integrity != nil {
				return ErrRecoveryRequired
			}
		}
		// The publication record of a typed pin sits beside the typed v3
		// receipt, which the ordinary publication reader refuses (CKP-114: it
		// refused every published transition-cleaned workspace, M5 W6 M.3).
		var published bool
		var e error
		if typed {
			published, e = store.ReadTransitionPublicationMetadata(ctx, pin.CheckpointID, pin.ManifestSHA256, owner.SHA256())
		} else {
			published, e = store.ReadPublicationMetadata(ctx, pin.CheckpointID, pin.ManifestSHA256)
		}
		if e != nil {
			return e
		}
		if published {
			names[pin.CheckpointID+".provenance.json"] = true
		}
		for _, suffix := range []string{".ownership.json", ".collection-intent.json", ".collected.json"} {
			names[pin.CheckpointID+suffix] = true
		}
	}
	return checkpointDrainMetadataInventory(ctx, workspace, "checkpoint-artifacts", names)
}

// transitionCleanedQuarantines are the families a retirement or disposal
// moves runtime trees into before removing them.
var transitionCleanedQuarantines = []string{"checkpoint-resume-quarantine", "checkpoint-transition-quarantine", "checkpoint-transition-ambiguous-quarantine", "ordinary-resume-quarantine"}

// transitionCleanedFamiliesTerminal: every quarantine is empty, every
// collection intent has its verified completion, and checkpoint-cleanup-files
// holds only plans for directories this lineage's collectors removed.
func transitionCleanedFamiliesTerminal(ctx context.Context, workspace, profile string, g checkpointProjection) error {
	for _, name := range transitionCleanedQuarantines {
		if err := checkpointCleanupInventory(workspace, name, map[string]bool{}); err != nil {
			return err
		}
	}
	// Accounting refuses a malformed ordinary collection record; only a valid
	// intent without its completion reaches this check alone, which needs an
	// earlier ordinary generation (VerifyCollectedCheckpointHistory's tests).
	if err := checkpointVerifyCollectionCompletions(ctx, workspace, profile, g); err != nil {
		return err
	}
	_, collected, err := transitionCollectedDisk(ctx, workspace, profile, g)
	if err != nil {
		return err
	}
	if err = transitionCollectionsComplete(workspace, collected); err != nil {
		return err
	}
	return transitionCleanupPlansExpected(ctx, workspace, g)
}

// transitionCollectionsComplete refuses a typed collection intent without its
// verified completion (transitionCollectedDisk accepts one: accounting retains
// an interrupted collection, the drain must not).
func transitionCollectionsComplete(workspace string, collected map[string]bool) error {
	allowed := map[string]bool{}
	for id := range collected {
		allowed[id+".intent.json"] = true
		allowed[id+".completed.json"] = true
	}
	return checkpointCleanupInventory(workspace, "checkpoint-transition-collections", allowed)
}
