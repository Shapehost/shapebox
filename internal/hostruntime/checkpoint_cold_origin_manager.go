package hostruntime

import (
	"context"
	"os"
	"path/filepath"
)

// resolveColdOrigin never treats a caller's hash as ownership evidence. Both
// immutable receipts and the completed collection graph are independently read.
func resolveColdOrigin(ctx context.Context, workspace string, a *CheckpointColdOrigin) (CheckpointColdRecoveryResult, error) {
	var r CheckpointColdRecoveryResult
	if a == nil || !a.Valid() || filepath.Base(workspace) != a.ColdOperationID {
		return r, ErrProfileConflict
	}
	if err := trusted(workspace, true); err != nil {
		return r, err
	}
	if err := trusted(filepath.Join(workspace, "checkpoint-cold-recovery"), true); err != nil {
		return r, err
	}
	raw, err := readCheckpointCleanupFile(filepath.Join(workspace, "checkpoint-cold-recovery", "completed.json"))
	if err != nil || decode(raw, &r) != nil || !r.ValidFor(r.Command) {
		return r, ErrRecoveryRequired
	}
	source := filepath.Join(filepath.Dir(workspace), a.SourceDiskOwnerOperationID)
	if err = trusted(source, true); err != nil {
		return r, err
	}
	var collected CheckpointCleanupResult
	raw, err = readCheckpointCleanupFile(filepath.Join(source, "checkpoint-deletions", "completed.json"))
	if err != nil || decode(raw, &collected) != nil || !a.ValidFor(r, collected) {
		return r, ErrRecoveryRequired
	}
	if err = verifyColdPreparedMetadata(workspace, r.Command, r.Status.ProfileSHA256); err != nil {
		return r, err
	}
	if _, err = VerifyCollectedCheckpointHistory(ctx, source); err != nil {
		return r, err
	}
	return r, ctx.Err()
}

// A cold owner always needs its signed origin; ordinary create owners must not
// acquire one merely by supplying another machine's otherwise valid receipts.
func checkColdOrigin(ctx context.Context, workspace, profile string, a *CheckpointColdOrigin) error {
	_, err := os.Lstat(filepath.Join(workspace, "checkpoint-cold-recovery"))
	if os.IsNotExist(err) {
		if a != nil {
			return ErrProfileConflict
		}
		return nil
	}
	if err != nil {
		return err
	}
	r, err := resolveColdOrigin(ctx, workspace, a)
	if err != nil {
		return err
	}
	if r.Status.ProfileSHA256 != profile {
		return ErrProfileConflict
	}
	return nil
}
func coldRestartRoot(ctx context.Context, workspace string, r restartRecord) bool {
	a := r.Spec.ColdOrigin
	if a == nil || checkColdOrigin(ctx, workspace, r.ProfileSHA256, a) != nil {
		return false
	}
	return r.Spec.PreviousOperationID == a.ColdOperationID && r.Spec.PreviousCommandSHA256 == a.ColdCommandSHA256 && r.Spec.DiskOwnerOperationID == a.ColdOperationID && r.Spec.Generation == a.ColdGeneration+1
}

// addCollectedPredecessors composes genuine stopped predecessors with checkpoint
// exit receipts. It never turns a checkpoint exit into a graceful-stop journal.
func addCollectedPredecessors(ctx context.Context, workspace string, g checkpointProjection, completed CheckpointCleanupResult, h *CheckpointDrainHistory) error {
	lineage, err := readRestartLineage(workspace)
	if err != nil {
		return err
	}
	var anchor *CheckpointColdOrigin
	for _, s := range g.suspends {
		if s.ColdOrigin != nil {
			if anchor != nil && anchor.SHA256() != s.ColdOrigin.SHA256() {
				return ErrRecoveryRequired
			}
			anchor = s.ColdOrigin
		}
	}
	for _, p := range lineage.Records {
		if p.Record.Spec.ColdOrigin != nil {
			if anchor != nil && anchor.SHA256() != p.Record.Spec.ColdOrigin.SHA256() {
				return ErrRecoveryRequired
			}
			anchor = p.Record.Spec.ColdOrigin
		}
	}
	if err = checkColdOrigin(ctx, workspace, h.ProfileSHA256, anchor); err != nil {
		return err
	}
	// Every collected history has exactly one source before the first
	// resume. With no restart journals it must be the disk owner itself.
	// Counting only journal tails would accept a missing entire lineage.
	var source string
	for id := range h.Operations {
		if h.CheckpointResumed[id] {
			continue
		}
		if source != "" {
			return ErrRecoveryRequired
		}
		source = id
	}
	if source == "" || (len(lineage.Records) == 0 && source != h.DiskOwnerOperationID) {
		return ErrRecoveryRequired
	}
	sourceGeneration := int64(1)
	expected := map[string]string{}
	if anchor != nil {
		if anchor.ColdOperationID != h.DiskOwnerOperationID {
			return ErrRecoveryRequired
		}
		sourceGeneration = anchor.ColdGeneration
		expected[anchor.ColdOperationID] = anchor.ColdCommandSHA256
	}
	for id, p := range lineage.Records {
		if !p.Prepared || !p.Committed || !p.Retired || !p.Launch || p.Record.ProfileSHA256 != h.ProfileSHA256 {
			return ErrRecoveryRequired
		}
		// Before adding ordinary stop receipts, the operations map contains
		// only checkpoint intervals. Only the last ordinary start can be
		// their source. A checkpoint exit cannot replace a predecessor stop.
		spec := p.Record.Spec
		if spec.DiskOwnerOperationID != h.DiskOwnerOperationID || (spec.ColdOrigin == nil) != (anchor == nil) {
			return ErrRecoveryRequired
		}
		if _, checkpointExit := h.Operations[spec.PreviousOperationID]; checkpointExit {
			return ErrRecoveryRequired
		}
		if _, successor := lineage.Successors[id]; !successor {
			sourceGeneration = spec.Generation
			if id != source {
				return ErrRecoveryRequired
			}
		}
		for op, hash := range map[string]string{id: spec.CommandSHA256, spec.PreviousOperationID: spec.PreviousCommandSHA256} {
			if old, ok := expected[op]; ok && old != hash {
				return ErrRecoveryRequired
			}
			expected[op] = hash
		}
	}
	for _, s := range g.suspends {
		if s.Source.StartOperationID == source && s.Source.Generation != sourceGeneration {
			return ErrRecoveryRequired
		}
	}
	for id, hash := range expected {
		if existing, ok := h.Operations[id]; ok {
			if existing.CommandSHA256 != hash || existing.ProfileSHA256 != h.ProfileSHA256 {
				return ErrRecoveryRequired
			}
			continue
		}
		var stopped PersistentStatus
		if err = execRead(filepath.Join(workspace, "persistent", id+".stopped.json"), &stopped); err != nil {
			return err
		}
		if !stopped.ValidObservation() || stopped.State != "stopped" || stopped.StoppedAt == nil || !stopped.Evidence.CleanupVerified || stopped.OperationID != id || stopped.CommandSHA256 != hash || stopped.ProfileSHA256 != h.ProfileSHA256 || completed.CompletedAt.Before(*stopped.StoppedAt) {
			return ErrRecoveryRequired
		}
		h.Operations[id] = CheckpointDrainedOperation{hash, h.ProfileSHA256, stopped.StartedAt, *stopped.StoppedAt}
	}
	// A retained pair can only be prepared after the predecessor stopped,
	// and must be prepared before the successor starts.
	for id, p := range lineage.Records {
		if p.Record.PreparedAt.Before(h.Operations[p.Record.Spec.PreviousOperationID].ExitedAt) || h.Operations[id].StartedAt.Before(p.Record.PreparedAt) {
			return ErrRecoveryRequired
		}
	}
	return ctx.Err()
}
