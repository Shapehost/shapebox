package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"time"
)

func transitionAmbiguousDisposalNode(ctx context.Context, tx *sql.Tx, leaf *x509.Certificate, id string) (CheckpointOperation, TransitionAmbiguousDisposalOperation, error) {
	op, err := readTransitionAmbiguousDisposal(ctx, tx, id)
	if err != nil {
		return CheckpointOperation{}, op, nodeRecord(err)
	}
	cp, err := checkpointNode(ctx, tx, leaf, op.CheckpointID)
	if err != nil {
		return cp, op, err
	}
	// The lookup above discovers the checkpoint only. Read immutable completion
	// again after acquiring its serialization locks so concurrent replay observes
	// the first transaction's committed result, not a stale pre-lock snapshot.
	op, err = readTransitionAmbiguousDisposal(ctx, tx, id)
	return cp, op, err
}
func (s *Store) prepareTransitionAmbiguousDisposal(ctx context.Context, leaf *x509.Certificate, operation, hash string) (hostruntime.TransitionAmbiguousDisposalPreparationRequest, executiongrant.Grant, error) {
	var q hostruntime.TransitionAmbiguousDisposalPreparationRequest
	var grant executiongrant.Grant
	if !commandID.MatchString(operation) || !commandHash.MatchString(hash) {
		return q, grant, ErrInvalid
	}
	if s.signer == nil {
		return q, grant, ErrNoCapacity
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return q, grant, err
	}
	defer tx.Rollback()
	cp, op, err := transitionAmbiguousDisposalNode(ctx, tx, leaf, operation)
	if err != nil {
		return q, grant, err
	}
	if op.Command.SHA256() != hash {
		return q, grant, ErrConflict
	}
	if _, err = transitionAmbiguousDisposalPending(ctx, tx, cp, op); err != nil {
		return q, grant, err
	}
	var now time.Time
	var raw []byte
	if err = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return q, grant, err
	}
	now = now.UTC()
	if err = tx.QueryRowContext(ctx, `SELECT preparation_request FROM checkpoint_transition_lifecycle WHERE operation_id=$1 FOR UPDATE`, operation).Scan(&raw); err != nil {
		return q, grant, err
	}
	if len(raw) > 0 && json.Unmarshal(raw, &q) != nil {
		return q, grant, ErrConflict
	}
	if !q.ValidAt(now) {
		q = hostruntime.TransitionAmbiguousDisposalPreparationRequest{Version: 1, Command: op.Command, IssuedAt: now, ExpiresAt: now.Add(9 * time.Minute)}
		if !q.Valid() {
			return q, grant, ErrConflict
		}
		raw, _ = json.Marshal(q)
		if _, err = tx.ExecContext(ctx, `UPDATE checkpoint_transition_lifecycle SET preparation_request=$2 WHERE operation_id=$1`, operation, string(raw)); err != nil {
			return q, grant, err
		}
	}
	grant, err = s.signer.SignCheckpoint(executiongrant.CheckpointTransitionAmbiguousDisposalPrepareScope, q.SHA256(), cp.NodeID, op.Command.Retirement.Command.Execution.Request.Command.Identity.NodeGenerationSHA256, operation, now, q.ExpiresAt)
	if err != nil {
		return q, grant, err
	}
	if err = tx.Commit(); err != nil {
		return hostruntime.TransitionAmbiguousDisposalPreparationRequest{}, executiongrant.Grant{}, err
	}
	return q, grant, nil
}

func (s *Store) authorizeTransitionAmbiguousDisposal(ctx context.Context, leaf *x509.Certificate, input hostruntime.TransitionAmbiguousDisposalExecution) (executiongrant.Grant, error) {
	var grant executiongrant.Grant
	if !input.Valid() {
		return grant, ErrInvalid
	}
	if s.signer == nil {
		return grant, ErrNoCapacity
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return grant, err
	}
	defer tx.Rollback()
	cp, op, err := transitionAmbiguousDisposalNode(ctx, tx, leaf, input.Command.OperationID)
	if err != nil {
		return grant, err
	}
	if op.Command.SHA256() != input.Command.SHA256() {
		return grant, ErrConflict
	}
	if _, err = transitionAmbiguousDisposalPending(ctx, tx, cp, op); err != nil {
		return grant, err
	}
	var now time.Time
	var raw []byte
	if err = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return grant, err
	}
	now = now.UTC()
	if err = tx.QueryRowContext(ctx, `SELECT preparation_request FROM checkpoint_transition_lifecycle WHERE operation_id=$1`, op.Command.OperationID).Scan(&raw); err != nil {
		return grant, err
	}
	var q hostruntime.TransitionAmbiguousDisposalPreparationRequest
	p := input.Preparation
	if json.Unmarshal(raw, &q) != nil || !q.ValidAt(now) || q.Command.SHA256() != op.Command.SHA256() || p.RequestSHA256 != q.SHA256() || p.PreparedAt.Before(q.IssuedAt) || p.PreparedAt.After(now.Add(5*time.Second)) || !p.ExpiresAt.After(now) || p.ExpiresAt.After(q.ExpiresAt) {
		return grant, ErrConflict
	}
	grant, err = s.signTransitionLifecycle(ctx, tx, executiongrant.CheckpointTransitionAmbiguousDisposalScope, cp.NodeID, op.Command.Retirement.Command.Execution.Request.Command.Identity.NodeGenerationSHA256, op.Command.OperationID, input.SHA256(), input, now, p.ExpiresAt)
	if err != nil {
		return grant, err
	}
	if err = tx.Commit(); err != nil {
		return executiongrant.Grant{}, err
	}
	return grant, nil
}

func (s *Store) completeTransitionAmbiguousDisposal(ctx context.Context, leaf *x509.Certificate, input hostruntime.TransitionAmbiguousDisposalResult) (TransitionAmbiguousDisposalOperation, bool, error) {
	var zero TransitionAmbiguousDisposalOperation
	if !input.ValidFor(input.Command) {
		return zero, false, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return zero, false, err
	}
	defer tx.Rollback()
	cp, op, err := transitionAmbiguousDisposalNode(ctx, tx, leaf, input.Command.OperationID)
	if err != nil {
		return zero, false, err
	}
	if !input.ValidFor(op.Command) {
		return zero, false, ErrConflict
	}
	if op.Result != nil {
		if !sameCheckpointJSON(op.Result, input) {
			return zero, false, ErrConflict
		}
		return confirmedRelease(op, true, tx.Commit())
	}
	terminal, err := readTransitionAmbiguous(ctx, tx, op.Command.Retirement.Command.OperationID)
	if err != nil {
		return zero, false, err
	}
	if terminal.Result == nil || !sameCheckpointJSON(terminal.Result, op.Command.Retirement) || cp.State != "transition_terminal" || cp.ResumeCommand == nil || cp.ResumeCommand.SHA256() != op.Command.Retirement.Command.Execution.Request.Command.SHA256() {
		return zero, false, ErrConflict
	}
	resume := op.Command.Retirement.Command.Execution.Request.Command.Identity.OperationID
	if err = transitionCopyHeld(ctx, tx, cp, resume, op.Command.CopyBudgetMiB()); err != nil {
		return zero, false, err
	}
	execution := hostruntime.TransitionAmbiguousDisposalExecution{Command: input.Command, Preparation: input.Preparation}
	var raw []byte
	var authorized, until, now time.Time
	if err = tx.QueryRowContext(ctx, `SELECT execution,authorized_at,expires_at FROM checkpoint_transition_execution_grants WHERE operation_id=$1 AND execution_sha256=$2`, op.Command.OperationID, execution.SHA256()).Scan(&raw, &authorized, &until); err != nil {
		return zero, false, ErrConflict
	}
	var issued hostruntime.TransitionAmbiguousDisposalExecution
	if json.Unmarshal(raw, &issued) != nil || !issued.AcceptsResult(input) || issued.SHA256() != execution.SHA256() || input.CompletedAt.Before(authorized) || !input.CompletedAt.Before(until) {
		return zero, false, ErrConflict
	}
	if err = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return zero, false, err
	}
	now = now.UTC()
	if input.CompletedAt.After(now.Add(5 * time.Second)) {
		return zero, false, ErrConflict
	}
	var current bool
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM machines WHERE id=$1 AND current_operation_id=$2 AND assignment_id=$3 AND generation=$4 AND desired_state='suspended' AND observed_state='suspended')`, cp.MachineID, resume, op.Command.Retirement.Command.Execution.Request.Command.Identity.AssignmentID, op.Command.Retirement.Command.Execution.Request.Command.Identity.MachineGeneration).Scan(&current); err != nil {
		return zero, false, err
	}
	if !current {
		return zero, false, ErrConflict
	}
	body, _ := json.Marshal(input)
	if _, err = tx.ExecContext(ctx, `UPDATE checkpoint_transition_lifecycle SET result=$2,completed_at=$3 WHERE operation_id=$1 AND result IS NULL`, op.Command.OperationID, string(body), input.CompletedAt); err != nil {
		return zero, false, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO checkpoint_resume_copy_releases(resume_operation_id,checkpoint_id,release_operation_id,copy_disk_mib,receipt,completed_at) VALUES($1,$2,$3,$4,$5,$6)`, resume, cp.ID, op.Command.OperationID, op.Command.CopyBudgetMiB(), string(body), input.CompletedAt); err != nil {
		return zero, false, err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE machine_reservations SET compute_released_at=$2 WHERE machine_id=$1 AND compute_released_at IS NULL AND released_at IS NULL`, cp.MachineID, input.CompletedAt); err != nil {
		return zero, false, err
	}
	// Source/checkpoint reservations remain held. Only this immutable target copy
	// and its no-longer-running compute allocation are released by physical proof.
	var revision int64
	if err = tx.QueryRowContext(ctx, `UPDATE operations SET status='succeeded',revision=revision+1,observed_state=$2 WHERE id=$1 RETURNING revision`, op.Command.OperationID, string(body)).Scan(&revision); err != nil {
		return zero, false, err
	}
	if err = observationEvent(ctx, tx, op.Command.OperationID, "operation.transitioned", revision, body); err != nil {
		return zero, false, err
	}
	op.Result = &input
	return confirmedRelease(op, false, tx.Commit())
}
