package machines

import (
	"context"
	"database/sql"
	"encoding/json"

	"github.com/ccycv/agents-cloud/internal/hostruntime"
)

// ordinaryRecoveryCopyAllocation identifies only the failed initial resume copy.
// Terminal drain is a prerequisite, not permission to release this allocation.
// The caller must hold the normal quota/node/machine/checkpoint locks and obtain
// a separately authorized protected disposal receipt before changing any hold.
func ordinaryRecoveryCopyAllocation(ctx context.Context, tx *sql.Tx, cp CheckpointOperation, o OrdinaryResumeRecoveryOperation) (int64, error) {
	if o.Result == nil || !o.Result.ValidFor(o.Command) || cp.ID != o.CheckpointID || cp.State != "resume_recovering" || cp.ResumeCommand == nil || !sameCheckpointJSON(cp.ResumeCommand.CheckpointResume, o.Command.Resume) {
		return 0, ErrConflict
	}
	var terminal, raw, receipt []byte
	var additional, held int64
	var released bool
	if err := tx.QueryRowContext(ctx, `SELECT result FROM checkpoint_ordinary_resume_recoveries WHERE operation_id=$1 AND checkpoint_id=$2 AND resume_operation_id=$3`, o.Command.OperationID, cp.ID, o.Command.Resume.Identity.OperationID).Scan(&terminal); err != nil {
		return 0, err
	}
	var accepted hostruntime.OrdinaryResumeRecoveryResult
	if json.Unmarshal(terminal, &accepted) != nil || !accepted.ValidFor(o.Command) || accepted.SHA256() != o.Result.SHA256() {
		return 0, ErrConflict
	}
	if err := tx.QueryRowContext(ctx, `SELECT command,resume_receipt,additional_disk_mib FROM checkpoint_resume_attempts WHERE operation_id=$1 AND checkpoint_id=$2 AND project_id=$3 AND machine_id=$4 AND node_id=$5`, o.Command.Resume.Identity.OperationID, cp.ID, cp.ProjectID, cp.MachineID, cp.NodeID).Scan(&raw, &receipt, &additional); err != nil {
		return 0, err
	}
	var original Command
	if json.Unmarshal(raw, &original) != nil || !original.Valid() || original.Version != 5 || original.CheckpointResume == nil || original.CheckpointResume.Version != 1 || original.CheckpointResume.RetryOwnership != nil || original.Generation != original.CheckpointResume.Manifest.Source.Generation+1 || !sameCheckpointJSON(original, cp.ResumeCommand) || !sameCheckpointJSON(original.CheckpointResume, o.Command.Resume) || len(receipt) != 0 || additional != 0 {
		return 0, ErrConflict
	}
	budget := original.CheckpointResume.Manifest.Resources.MemoryMiB + original.CheckpointResume.Manifest.Resources.DiskMiB + 64
	if budget <= 0 {
		return 0, ErrConflict
	}
	if err := tx.QueryRowContext(ctx, `SELECT disk_mib,EXISTS(SELECT 1 FROM checkpoint_resume_copy_releases WHERE resume_operation_id=$4) FROM machine_checkpoint_reservations WHERE checkpoint_id=$1 AND project_id=$2 AND node_id=$3 AND released_at IS NULL`, cp.ID, cp.ProjectID, cp.NodeID, original.OperationID).Scan(&held, &released); err != nil {
		return 0, err
	}
	if released || held != 3*budget {
		return 0, ErrConflict
	}
	return budget, nil
}

// ordinaryRecoverySourceChain retains every accepted predecessor rather than
// treating the failed target's terminal receipt as proof about other copies.
// It is read-only input to a separately authorized protected cleanup command.
type ordinaryRecoverySourceChain struct {
	Checkpoints []CheckpointOperation
	Source      Command
}

func ordinaryRecoveryChain(ctx context.Context, tx *sql.Tx, cp CheckpointOperation, o OrdinaryResumeRecoveryOperation) (ordinaryRecoverySourceChain, error) {
	var out ordinaryRecoverySourceChain
	if o.Result == nil || !o.Result.ValidFor(o.Command) || cp.ID != o.CheckpointID || cp.State != "resume_recovering" || cp.ResumeCommand == nil || cp.ResumeReceipt != nil || !sameCheckpointJSON(cp.ResumeCommand.CheckpointResume, o.Command.Resume) {
		return out, ErrConflict
	}
	rows, err := tx.QueryContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE machine_id=$1 AND project_id=$2 AND node_id=$3 ORDER BY id FOR UPDATE`, cp.MachineID, cp.ProjectID, cp.NodeID)
	if err != nil {
		return out, err
	}
	byResume := map[string]CheckpointOperation{}
	all := map[string]CheckpointOperation{}
	for rows.Next() {
		entry, e := scanCheckpoint(rows)
		if e != nil {
			rows.Close()
			return out, e
		}
		// CKP-105 S4: a settled suspend abort is no lineage link.
		if entry.State == "suspend_aborted" {
			continue
		}
		if len(all) >= 1024 || entry.SuspendCommand == nil || entry.SuspendReceipt == nil || !entry.SuspendReceipt.ValidFor(*entry.SuspendCommand) || entry.ResumeCommand == nil || !entry.ResumeCommand.Valid() || entry.ResumeCommand.Version != 5 || entry.ResumeCommand.CheckpointResume == nil || entry.ResumeCommand.CheckpointResume.Version != 1 || entry.ResumeCommand.CheckpointResume.RetryOwnership != nil || entry.ResumeCommand.CheckpointResume.ManifestSHA256 != entry.SuspendReceipt.Manifest.SHA256() || entry.ResumeRetirementCommand != nil || entry.AbortCommand != nil || entry.CleanupCommand != nil {
			rows.Close()
			return out, ErrConflict
		}
		if entry.ID == cp.ID {
			if entry.State != "resume_recovering" || entry.ResumeReceipt != nil || o.Command.ExpectedOwnership.SourceExit == nil || entry.SuspendReceipt.SourceExit != *o.Command.ExpectedOwnership.SourceExit || !sameCheckpointJSON(entry.ResumeCommand, cp.ResumeCommand) {
				rows.Close()
				return out, ErrConflict
			}
		} else {
			if (entry.State != "running" && entry.State != "retired") || entry.ResumeReceipt == nil || !entry.ResumeReceipt.ValidFor(*entry.ResumeCommand.CheckpointResume) {
				rows.Close()
				return out, ErrConflict
			}
			if entry.State == "retired" && (entry.CollectCommand == nil || entry.CollectReceipt == nil || !entry.CollectReceipt.ValidFor(*entry.CollectCommand) || entry.CollectCommand.Target.Manifest.SHA256() != entry.SuspendReceipt.Manifest.SHA256()) {
				rows.Close()
				return out, ErrConflict
			}
			if _, exists := byResume[entry.ResumeCommand.OperationID]; exists {
				rows.Close()
				return out, ErrConflict
			}
			byResume[entry.ResumeCommand.OperationID] = entry
		}
		all[entry.ID] = entry
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return out, err
	}
	if _, ok := all[cp.ID]; !ok {
		return out, ErrConflict
	}
	current := all[cp.ID]
	seen := map[string]bool{}
	for {
		if seen[current.ID] {
			return out, ErrConflict
		}
		seen[current.ID] = true
		out.Checkpoints = append(out.Checkpoints, current)
		source := current.SuspendReceipt.Manifest.Source
		if source.ProjectID != cp.ProjectID || source.MachineID != cp.MachineID || source.NodeID != cp.NodeID || source.NodeGenerationSHA256 != o.Command.Resume.Identity.NodeGenerationSHA256 {
			return out, ErrConflict
		}
		previous, ok := byResume[source.StartOperationID]
		if !ok {
			start, e := loadCommand(ctx, tx, cp.NodeID, source.StartOperationID)
			if e != nil {
				return out, e
			}
			if !start.Valid() || start.CheckpointResume != nil || start.CheckpointTransition != nil || start.CheckpointColdRecovery != nil || start.Generation != source.Generation || start.SHA256() != source.StartCommandSHA256 || start.MachineID != cp.MachineID || start.NodeGeneration != source.NodeGenerationSHA256 || start.AssignmentID != source.AssignmentID || start.Epoch != source.AssignmentEpoch {
				return out, ErrConflict
			}
			out.Source = start
			break
		}
		if previous.ResumeCommand.Generation != source.Generation || previous.ResumeCommand.AssignmentID != source.AssignmentID || previous.ResumeCommand.Epoch != source.AssignmentEpoch || previous.ResumeCommand.SHA256() != source.StartCommandSHA256 || previous.ResumeReceipt.Runtime != current.SuspendReceipt.SourceExit.Runtime {
			return out, ErrConflict
		}
		// Preserve the independent immutable attempt receipt, not only the mutable
		// latest checkpoint pointer used to traverse the source relationship.
		var raw, receipt []byte
		if e := tx.QueryRowContext(ctx, `SELECT command,resume_receipt FROM checkpoint_resume_attempts WHERE operation_id=$1 AND checkpoint_id=$2`, previous.ResumeCommand.OperationID, previous.ID).Scan(&raw, &receipt); e != nil {
			return out, e
		}
		var original Command
		var accepted hostruntime.ResumeResult
		if json.Unmarshal(raw, &original) != nil || json.Unmarshal(receipt, &accepted) != nil || !sameCheckpointJSON(original, previous.ResumeCommand) || !sameCheckpointJSON(accepted, previous.ResumeReceipt) {
			return out, ErrConflict
		}
		current = previous
	}
	if len(seen) != len(all) {
		return out, ErrConflict
	}
	return out, nil
}
