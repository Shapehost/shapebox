package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// SuspendFailureReport is a node's report of the helper's typed cause for a
// checkpoint suspend that can no longer succeed (CKP-105 follow-up, slice S1
// of docs/design/checkpoint-post-pause-recovery.md): it failed at a step after
// its durable intent, or the helper refused it because that intent is
// retained (class intent_retained). OperationID is the suspend operation and
// CommandSHA256 the suspend command's digest.
//
// It is diagnostic evidence only: recording it changes no checkpoint,
// machine, operation, hold or reservation state and authorizes nothing. The
// checkpoint stays 'suspending' and every hold stays, exactly as before.
type SuspendFailureReport struct {
	Version       int                      `json:"version"`
	CheckpointID  string                   `json:"checkpoint_id"`
	OperationID   string                   `json:"operation_id"`
	CommandSHA256 string                   `json:"command_sha256"`
	Cause         hostruntime.FailureCause `json:"cause"`
}

// Valid checks the report's shape before any identity or database work. Only
// a cause that leaves the intent retained is a suspend failure report; a
// refusal before the intent is retryable and is never recorded.
func (r SuspendFailureReport) Valid() bool {
	return r.Version == 1 && commandID.MatchString(r.CheckpointID) && commandID.MatchString(r.OperationID) && resumeFailureDigest.MatchString(r.CommandSHA256) && hostruntime.SuspendFailureCauseRetained(r.Cause) && !hostruntime.TransitionOnlyStage(r.Cause.Stage)
}

// CheckpointSuspendFailureSummary is the tenant-visible part of a recorded
// suspend failure: only the fixed stage and class enums and the time. The
// cause's errno and host-only message stay in the record
// (CheckpointSuspendFailure) for operators.
type CheckpointSuspendFailureSummary struct {
	Stage      string    `json:"stage"`
	Class      string    `json:"class"`
	RecordedAt time.Time `json:"recorded_at"`
}

// CheckpointSuspendFailure is the recorded report of one checkpoint.
type CheckpointSuspendFailure struct {
	Report     SuspendFailureReport `json:"report"`
	RecordedAt time.Time            `json:"recorded_at"`
}

// RecordCheckpointSuspendFailure records the node's report on its own
// suspending checkpoint, once. It takes checkpointNode's locks in their fixed
// order (project quota, node, machine, checkpoint), like every node
// checkpoint writer, so another node is refused before any lock with the
// answer an unknown checkpoint gets. The checkpoint must still be
// 'suspending' with exactly this suspend command and no receipt. An identical
// report is a replay (true); a different one is a conflict, and so is any
// report after the receipt. Nothing else in the row changes.
func (s *Store) RecordCheckpointSuspendFailure(ctx context.Context, leaf *x509.Certificate, input SuspendFailureReport) (bool, error) {
	if !input.Valid() {
		return false, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return false, e
	}
	defer tx.Rollback()
	r, e := checkpointNode(ctx, tx, leaf, input.CheckpointID)
	if e != nil {
		return false, e
	}
	if r.State != "suspending" || r.SuspendCommand == nil || r.SuspendReceipt != nil || r.SuspendCommand.CheckpointID != input.CheckpointID || r.SuspendCommand.Source.SuspendOperationID != input.OperationID || r.SuspendCommand.SHA256() != input.CommandSHA256 {
		return false, ErrConflict
	}
	var old sql.NullString
	if e = tx.QueryRowContext(ctx, `SELECT suspend_failure::text FROM machine_checkpoints WHERE id=$1`, r.ID).Scan(&old); e != nil {
		return false, e
	}
	if old.Valid {
		var previous SuspendFailureReport
		if json.Unmarshal([]byte(old.String), &previous) == nil && previous == input {
			if e = tx.Commit(); e != nil {
				return false, e
			}
			return true, nil
		}
		return false, ErrConflict
	}
	encoded, _ := json.Marshal(input)
	if _, e = tx.ExecContext(ctx, `UPDATE machine_checkpoints SET suspend_failure=$2,suspend_failure_recorded_at=clock_timestamp() WHERE id=$1 AND suspend_failure IS NULL`, r.ID, string(encoded)); e != nil {
		return false, e
	}
	return false, tx.Commit()
}

// CheckpointSuspendFailureRecord reads the full recorded report of one
// checkpoint for operator diagnosis. found is false when none was reported.
func (s *Store) CheckpointSuspendFailureRecord(ctx context.Context, checkpointID string) (_ CheckpointSuspendFailure, found bool, _ error) {
	var out CheckpointSuspendFailure
	if !commandID.MatchString(checkpointID) {
		return out, false, ErrInvalid
	}
	var raw sql.NullString
	var at sql.NullTime
	e := s.db.QueryRowContext(ctx, `SELECT suspend_failure::text,suspend_failure_recorded_at FROM machine_checkpoints WHERE id=$1`, checkpointID).Scan(&raw, &at)
	if errors.Is(e, sql.ErrNoRows) || (e == nil && !raw.Valid) {
		return out, false, nil
	}
	if e != nil {
		return out, false, e
	}
	if json.Unmarshal([]byte(raw.String), &out.Report) != nil || !out.Report.Valid() || out.Report.CheckpointID != checkpointID || !at.Valid {
		return out, false, ErrConflict
	}
	out.RecordedAt = at.Time.UTC()
	return out, true, nil
}

// suspendFailureSummary projects the stored report onto the tenant-visible
// summary. An unreadable record yields none rather than failing the read.
func suspendFailureSummary(raw []byte, at sql.NullTime) *CheckpointSuspendFailureSummary {
	if len(raw) == 0 || !at.Valid {
		return nil
	}
	var report SuspendFailureReport
	if json.Unmarshal(raw, &report) != nil || !report.Valid() {
		return nil
	}
	return &CheckpointSuspendFailureSummary{Stage: report.Cause.Stage, Class: report.Cause.Class, RecordedAt: at.Time.UTC()}
}
