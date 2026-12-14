package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"regexp"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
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
//
// AttemptKind and Phase are optional additions: empty names an ordinary
// resume attempt (the #663 report, byte-identical); ResumeAttemptTransition
// names a transition resume attempt, whose Phase is "prepare" or "launch"
// and whose CommandSHA256 is the transition command's digest. A transition
// attempt is also a checkpoint_resume_attempts row, so both kinds share the
// table.
type CheckpointResumeFailureReport struct {
	Version       int                      `json:"version"`
	CheckpointID  string                   `json:"checkpoint_id"`
	OperationID   string                   `json:"operation_id"`
	CommandSHA256 string                   `json:"command_sha256"`
	AttemptKind   string                   `json:"attempt_kind,omitempty"`
	Phase         string                   `json:"phase,omitempty"`
	Cause         hostruntime.FailureCause `json:"cause"`
}

// ResumeAttemptTransition is the AttemptKind of a transition resume report.
const ResumeAttemptTransition = "transition"

// Valid checks the report's shape before any identity or database work. An
// ordinary report has no phase and never names a transition-only stage.
func (r CheckpointResumeFailureReport) Valid() bool {
	if r.Version != 1 || !commandID.MatchString(r.CheckpointID) || !commandID.MatchString(r.OperationID) || !resumeFailureDigest.MatchString(r.CommandSHA256) || !r.Cause.Valid() {
		return false
	}
	// A suspend cause (CKP-105 follow-up S1) is never a resume report.
	if hostruntime.SuspendOnlyStage(r.Cause.Stage) || r.Cause.Class == hostruntime.SuspendIntentRetainedClass {
		return false
	}
	switch r.AttemptKind {
	case "":
		return r.Phase == "" && !hostruntime.TransitionOnlyStage(r.Cause.Stage)
	case ResumeAttemptTransition:
		return r.Phase == "prepare" || r.Phase == "launch"
	}
	return false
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
//
// A transition report (AttemptKind ResumeAttemptTransition) binds the same
// way to the node's own transition attempt: the stored command must be a
// transition command with this digest and checkpoint, and the attempt must
// have no launch receipt (checkpoint_transition_attempts.result). The node
// binding is checkpointNode's, which refuses another node before it takes
// any lock, with the answer an unknown checkpoint gets.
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
	if json.Unmarshal(raw, &command) != nil || command.OperationID != input.OperationID {
		return false, ErrConflict
	}
	switch input.AttemptKind {
	case "":
		if command.CheckpointResume == nil || command.CheckpointTransition != nil || command.CheckpointResume.SHA256() != input.CommandSHA256 || command.CheckpointResume.Manifest.CheckpointID != input.CheckpointID {
			return false, ErrConflict
		}
	case ResumeAttemptTransition:
		if command.CheckpointTransition == nil || command.CheckpointResume != nil || command.CheckpointTransition.SHA256() != input.CommandSHA256 || command.CheckpointTransition.Manifest.CheckpointID != input.CheckpointID {
			return false, ErrConflict
		}
		// A transition records its launch receipt on its own attempt row;
		// FOR SHARE orders this report against that completion.
		var launched bool
		e = tx.QueryRowContext(ctx, `SELECT result IS NOT NULL FROM checkpoint_transition_attempts WHERE operation_id=$1 FOR SHARE`, input.OperationID).Scan(&launched)
		if errors.Is(e, sql.ErrNoRows) {
			return false, ErrConflict
		}
		if e != nil {
			return false, e
		}
		completed = completed || launched
	default:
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
			return confirmedResult(true, tx.Commit())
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
