package machines

import (
	"context"
	"database/sql"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// releaseSuccessfulResumeCopy records independent retry-copy disposal under a
// terminal collection/cleanup proof. Never-launched attempts cannot use it.
func releaseSuccessfulResumeCopy(ctx context.Context, tx *sql.Tx, cp CheckpointOperation, receipt any) error {
	if cp.ResumeReceipt == nil {
		return nil
	}
	if cp.ResumeCommand == nil || cp.ResumeCommand.CheckpointResume == nil || !cp.ResumeReceipt.ValidFor(*cp.ResumeCommand.CheckpointResume) {
		return ErrConflict
	}
	if cp.ResumeCommand.CheckpointResume.Version == 1 {
		return nil
	}
	var op string
	switch r := receipt.(type) {
	case hostruntime.CheckpointCollectResult:
		if cp.CollectCommand == nil || !r.ValidFor(*cp.CollectCommand) || r.Command.Target.Manifest.CheckpointID != cp.ID || !sameCheckpointJSON(r.Command.Resume, cp.ResumeReceipt) {
			return ErrConflict
		}
		op = r.Command.OperationID
	case hostruntime.CheckpointCleanupResult:
		if !r.ValidFor(r.Command) || cp.SuspendReceipt == nil {
			return ErrConflict
		}
		found := false
		for _, p := range r.Command.Checkpoints {
			if p.CheckpointID == cp.ID && p.ManifestSHA256 == cp.SuspendReceipt.Manifest.SHA256() {
				found = true
			}
		}
		if !found {
			return ErrConflict
		}
		op = r.Command.OperationID
	default:
		return ErrConflict
	}
	var command, accepted []byte
	var budget int64
	if e := tx.QueryRowContext(ctx, `SELECT command,resume_receipt,additional_disk_mib FROM checkpoint_resume_attempts WHERE operation_id=$1 AND checkpoint_id=$2`, cp.ResumeCommand.OperationID, cp.ID).Scan(&command, &accepted, &budget); e != nil {
		return e
	}
	var c Command
	var r hostruntime.ResumeResult
	want := cp.ResumeCommand.Template.MemoryMiB + cp.ResumeCommand.Template.DiskMiB + 64
	if json.Unmarshal(command, &c) != nil || json.Unmarshal(accepted, &r) != nil || !sameCheckpointJSON(c, cp.ResumeCommand) || !sameCheckpointJSON(r, cp.ResumeReceipt) || budget != want {
		return ErrConflict
	}
	body, e := json.Marshal(receipt)
	if e != nil {
		return e
	}
	_, e = tx.ExecContext(ctx, `INSERT INTO checkpoint_resume_copy_releases(resume_operation_id,checkpoint_id,release_operation_id,copy_disk_mib,receipt) VALUES($1,$2,$3,$4,$5)`, c.OperationID, cp.ID, op, budget, string(body))
	return e
}
