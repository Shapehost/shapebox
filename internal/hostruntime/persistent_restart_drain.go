package hostruntime

import (
	"context"
	"os"
	"path/filepath"
)

// VerifyDeletedRestartHistory accepts only fully committed, stopped and deleted
// restart chains. It never repairs or removes journals or runtime resources.
func VerifyDeletedRestartHistory(ctx context.Context, workspace string) error {
	if ctx == nil {
		return ErrInvalid
	}
	if e := ctx.Err(); e != nil {
		return e
	}
	if e := trusted(workspace, true); e != nil {
		return e
	}
	lineage, e := readRestartLineage(workspace)
	if e != nil {
		return e
	}
	if _, err := os.Lstat(filepath.Join(workspace, "checkpoint-deletions")); err == nil {
		h, e := VerifyCollectedCheckpointHistory(ctx, workspace)
		if e != nil {
			return e
		}
		for id, p := range lineage.Records {
			if h.Operations[id].CommandSHA256 != p.Record.Spec.CommandSHA256 || h.Operations[p.Record.Spec.PreviousOperationID].CommandSHA256 != p.Record.Spec.PreviousCommandSHA256 {
				return ErrRecoveryRequired
			}
		}
		return nil
	} else if !os.IsNotExist(err) {
		return err
	}
	read := func(path string, out any) error {
		if e := ctx.Err(); e != nil {
			return e
		}
		if e := trusted(filepath.Dir(path), true); e != nil {
			return e
		}
		return execRead(path, out)
	}
	for id, phase := range lineage.Records {
		if e := ctx.Err(); e != nil {
			return e
		}
		if !phase.Prepared || !phase.Committed || !phase.Retired || !phase.Launch {
			return ErrRecoveryRequired
		}
		// Recheck every phase with descriptor-based single-link private-file reads.
		for _, item := range []struct{ id, suffix string }{{id, ".intent.json"}, {id, ".prepared.json"}, {id, ".launch.json"}, {phase.Record.Spec.PreviousOperationID, ".successor.json"}, {phase.Record.Spec.PreviousOperationID, ".retired.json"}} {
			var record restartRecord
			if read(filepath.Join(workspace, "persistent-lineage", item.id+item.suffix), &record) != nil || !sameRestartRecord(record, phase.Record) {
				return ErrRecoveryRequired
			}
		}
		if _, hasSuccessor := lineage.Successors[id]; hasSuccessor {
			continue
		}
		members, e := lineage.members(id)
		if e != nil {
			return e
		}
		history := map[string]PersistentStatus{}
		for _, member := range members {
			var stopped PersistentStatus
			if read(filepath.Join(workspace, "persistent", member+".stopped.json"), &stopped) != nil || !stopped.ValidObservation() || stopped.State != "stopped" || !stopped.Evidence.CleanupVerified || stopped.OperationID != member {
				return ErrRecoveryRequired
			}
			history[member] = stopped
		}
		for _, member := range members {
			p, linked := lineage.Records[member]
			if !linked {
				continue
			}
			child, parent := history[member], history[p.Record.Spec.PreviousOperationID]
			if child.CommandSHA256 != p.Record.Spec.CommandSHA256 || parent.CommandSHA256 != p.Record.Spec.PreviousCommandSHA256 || child.ProfileSHA256 != p.Record.ProfileSHA256 || parent.ProfileSHA256 != child.ProfileSHA256 || !sameRuntimeProfile(child.RuntimeProfile, p.Record.RuntimeProfile) || !sameRuntimeProfile(parent.RuntimeProfile, child.RuntimeProfile) {
				return ErrRecoveryRequired
			}
		}
		var intent, receipt DeleteReceipt
		if read(filepath.Join(workspace, "persistent-deletions", id+".intent.json"), &intent) != nil || read(filepath.Join(workspace, "persistent-deletions", id+".receipt.json"), &receipt) != nil || !receipt.Valid() || receipt != intent || receipt.OriginalOperationID != id || receipt.CommandSHA256 != history[id].CommandSHA256 || receipt.ProfileSHA256 != history[id].ProfileSHA256 {
			return ErrRecoveryRequired
		}
		for _, member := range members {
			if receipt.DeletedAt.Before(*history[member].StoppedAt) {
				return ErrRecoveryRequired
			}
		}
		if e = ctx.Err(); e != nil {
			return e
		}
		if e = persistentChainAbsent(workspace, members); e != nil {
			return e
		}
	}
	return ctx.Err()
}
