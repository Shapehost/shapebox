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

// RefuseCheckpointResumeRetirement settles an admitted resume retirement that
// the helper durably refused before any retirement intent of the claimed
// attempt existed (CKP-103). It is a settlement, not a destructive action:
// the checkpoint returns to resuming with the claimed attempt, its resume
// command, its copy budget and every reservation exactly as they were before
// admission, so a corrected retirement can be admitted again. Nothing is
// released and no machine, reservation or resume operation changes.
//
// It accepts only a retirement that never received execution authority: no
// execution row exists, so the control plane never signed an execution grant
// for it and no helper could have executed it. A retirement with an execution
// row keeps its completion path as the only exit. The refusal must bind the
// current command, and either the stored preparation request (stamped inside
// its window) or an earlier request (stamped before the stored one was
// issued, a helper replay of its own durable refusal).
//
// The node binding is checkpointNode's: an unlocked node pre-check before any
// lock, and another node's or an unknown checkpoint answered alike
// (ErrUnauthorized, SEC-61/SEC-64/SEC-67).
func (s *Store) RefuseCheckpointResumeRetirement(ctx context.Context, leaf *x509.Certificate, input hostruntime.CheckpointResumeRetirementRefusal) (CheckpointOperation, bool, error) {
	var zero CheckpointOperation
	if !input.ValidFor(input.Command) {
		return zero, false, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return zero, false, e
	}
	defer tx.Rollback()
	r, e := checkpointNode(ctx, tx, leaf, input.Command.Resume.Manifest.CheckpointID)
	if e != nil {
		return zero, false, e
	}
	historical, e := retirementOperation(ctx, tx, input.Command.OperationID)
	if errors.Is(e, sql.ErrNoRows) {
		return zero, false, ErrConflict
	}
	if e != nil {
		return zero, false, e
	}
	if historical.ID != r.ID || historical.ResumeRetirementCommand == nil || historical.ResumeRetirementCommand.SHA256() != input.Command.SHA256() {
		return zero, false, ErrConflict
	}
	if historical.ResumeRetirementRefusal != nil {
		if !sameCheckpointJSON(historical.ResumeRetirementRefusal, input) {
			return zero, false, ErrConflict
		}
		return confirmedRelease(historical, true, tx.Commit())
	}
	if historical.ResumeRetirementReceipt != nil {
		return zero, false, ErrConflict
	}
	if _, e = retirementCurrent(ctx, tx, r); e != nil {
		return zero, false, e
	}
	if r.ResumeRetirementCommand.SHA256() != input.Command.SHA256() {
		return zero, false, ErrConflict
	}
	var executions int
	if e = tx.QueryRowContext(ctx, `SELECT count(*) FROM checkpoint_resume_retirement_executions WHERE retirement_operation_id=$1`, input.Command.OperationID).Scan(&executions); e != nil {
		return zero, false, e
	}
	if executions != 0 {
		return zero, false, ErrConflict
	}
	var raw []byte
	if e = tx.QueryRowContext(ctx, `SELECT preparation_request FROM checkpoint_resume_retirements WHERE operation_id=$1`, input.Command.OperationID).Scan(&raw); e != nil {
		return zero, false, e
	}
	var q hostruntime.CheckpointResumeRetirementPreparationRequest
	if len(raw) == 0 || json.Unmarshal(raw, &q) != nil || !q.Valid() || q.Command.SHA256() != input.Command.SHA256() {
		return zero, false, ErrConflict
	}
	if input.RequestSHA256 == q.SHA256() {
		if !input.StampedUnder(q) {
			return zero, false, ErrConflict
		}
	} else if !input.RefusedAt.Before(q.IssuedAt) {
		return zero, false, ErrConflict
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return zero, false, e
	}
	now = now.UTC()
	if input.RefusedAt.After(now.Add(5 * time.Second)) {
		return zero, false, ErrConflict
	}
	body, _ := json.Marshal(input)
	if _, e = tx.ExecContext(ctx, `UPDATE checkpoint_resume_retirements SET refusal=$2,completed_at=$3 WHERE operation_id=$1 AND result IS NULL AND refusal IS NULL`, input.Command.OperationID, string(body), now); e != nil {
		return zero, false, e
	}
	if _, e = tx.ExecContext(ctx, `UPDATE machine_checkpoints SET state='resuming' WHERE id=$1 AND state='resume_retiring'`, r.ID); e != nil {
		return zero, false, e
	}
	var revision int64
	if e = tx.QueryRowContext(ctx, `UPDATE operations SET status='failed',revision=revision+1,observed_state=$2 WHERE id=$1 RETURNING revision`, input.Command.OperationID, string(body)).Scan(&revision); e != nil {
		return zero, false, e
	}
	if e = observationEvent(ctx, tx, input.Command.OperationID, "operation.transitioned", revision, body); e != nil {
		return zero, false, e
	}
	out, e := retirementOperation(ctx, tx, input.Command.OperationID)
	if e != nil {
		return zero, false, e
	}
	return confirmedRelease(out, false, tx.Commit())
}
