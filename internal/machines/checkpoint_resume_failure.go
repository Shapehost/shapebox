package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"regexp"
	"time"

	"github.com/ccycv/agents-cloud/internal/hostruntime"
)

var resumeFailureDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Retention of checkpoint_resume_failures: causes older than 30 days are
// deleted, at most checkpointResumeFailurePruneBatch per accepted report.
// The table therefore holds at most the reports of the last 30 days plus
// expired rows that later reports have not yet drained.
const (
	checkpointResumeFailureRetention  = "720 hours"
	checkpointResumeFailurePruneBatch = 64
)

// CheckpointResumeFailureReport is a node's report of the helper's typed cause
// for one failed ordinary resume attempt (CKP-12). It is diagnostic evidence
// only: recording it changes no checkpoint, machine, operation, hold or
// reservation state, authorizes nothing, and is never part of a tenant
// response. The cause holds host-only enums, an errno and a bounded host
// message (hostruntime.FailureCause); guest console bytes stay on the node.
type CheckpointResumeFailureReport struct {
	Version       int                      `json:"version"`
	CheckpointID  string                   `json:"checkpoint_id"`
	OperationID   string                   `json:"operation_id"`
	CommandSHA256 string                   `json:"command_sha256"`
	Cause         hostruntime.FailureCause `json:"cause"`
}

// Valid checks the report's shape before any identity or database work.
func (r CheckpointResumeFailureReport) Valid() bool {
	return r.Version == 1 && commandID.MatchString(r.CheckpointID) && commandID.MatchString(r.OperationID) && resumeFailureDigest.MatchString(r.CommandSHA256) && r.Cause.Valid()
}

// CheckpointResumeFailure is the recorded cause of one resume attempt.
type CheckpointResumeFailure struct {
	Report     CheckpointResumeFailureReport `json:"report"`
	RecordedAt time.Time                     `json:"recorded_at"`
}

// RecordCheckpointResumeFailure stores the latest typed failure cause of the
// node's own resume attempt in checkpoint_resume_failures. The attempt must belong to the authenticated
// node and checkpoint, carry exactly this resume command and have no resume
// receipt: a completed resume accepts no new failure. A later report of the
// same attempt replaces the earlier one (a redelivery can fail at another
// stage); an identical report is a replay. Every accepted report also prunes
// a bounded batch of expired causes (checkpointResumeFailureRetention).
func (s *Store) RecordCheckpointResumeFailure(ctx context.Context, leaf *x509.Certificate, input CheckpointResumeFailureReport) (bool, error) {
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
	var raw []byte
	var completed bool
	// FOR SHARE orders this report against CompleteResume of the same attempt.
	e = tx.QueryRowContext(ctx, `SELECT command,resume_receipt IS NOT NULL FROM checkpoint_resume_attempts WHERE operation_id=$1 AND checkpoint_id=$2 AND node_id=$3 FOR SHARE`, input.OperationID, r.ID, r.NodeID).Scan(&raw, &completed)
	if errors.Is(e, sql.ErrNoRows) {
		return false, ErrConflict
	}
	if e != nil {
		return false, e
	}
	var command Command
	if json.Unmarshal(raw, &command) != nil || command.OperationID != input.OperationID || command.CheckpointResume == nil || command.CheckpointResume.SHA256() != input.CommandSHA256 || command.CheckpointResume.Manifest.CheckpointID != input.CheckpointID {
		return false, ErrConflict
	}
	if completed {
		return false, ErrConflict
	}
	// Retention: an accepted report first deletes a bounded batch of causes
	// recorded more than checkpointResumeFailureRetention ago, oldest first,
	// so expired rows drain faster than reports add them. SKIP LOCKED keeps
	// concurrent reports from waiting on (or deadlocking over) each other's
	// batch; a skipped row goes with a later report.
	if _, e = tx.ExecContext(ctx, `DELETE FROM checkpoint_resume_failures WHERE operation_id IN (SELECT operation_id FROM checkpoint_resume_failures WHERE recorded_at<clock_timestamp()-$1::interval ORDER BY recorded_at,operation_id LIMIT $2 FOR UPDATE SKIP LOCKED)`, checkpointResumeFailureRetention, checkpointResumeFailurePruneBatch); e != nil {
		return false, e
	}
	var old sql.NullString
	if e = tx.QueryRowContext(ctx, `SELECT report::text FROM checkpoint_resume_failures WHERE operation_id=$1 FOR UPDATE`, input.OperationID).Scan(&old); e != nil && !errors.Is(e, sql.ErrNoRows) {
		return false, e
	}
	if old.Valid {
		var previous CheckpointResumeFailureReport
		if json.Unmarshal([]byte(old.String), &previous) == nil && previous == input {
			return true, tx.Commit()
		}
	}
	encoded, _ := json.Marshal(input)
	if _, e = tx.ExecContext(ctx, `INSERT INTO checkpoint_resume_failures(operation_id,report) VALUES($1,$2) ON CONFLICT(operation_id) DO UPDATE SET report=EXCLUDED.report,recorded_at=clock_timestamp()`, input.OperationID, string(encoded)); e != nil {
		return false, e
	}
	return false, tx.Commit()
}

// CheckpointResumeFailureCause reads the recorded cause of one resume attempt
// for operator diagnosis. found is false when none was reported.
func (s *Store) CheckpointResumeFailureCause(ctx context.Context, operationID string) (_ CheckpointResumeFailure, found bool, _ error) {
	var out CheckpointResumeFailure
	if !commandID.MatchString(operationID) {
		return out, false, ErrInvalid
	}
	var raw string
	var at time.Time
	e := s.db.QueryRowContext(ctx, `SELECT report::text,recorded_at FROM checkpoint_resume_failures WHERE operation_id=$1`, operationID).Scan(&raw, &at)
	if errors.Is(e, sql.ErrNoRows) {
		return out, false, nil
	}
	if e != nil {
		return out, false, e
	}
	if json.Unmarshal([]byte(raw), &out.Report) != nil || !out.Report.Valid() || out.Report.OperationID != operationID {
		return out, false, ErrConflict
	}
	out.RecordedAt = at.UTC()
	return out, true, nil
}
