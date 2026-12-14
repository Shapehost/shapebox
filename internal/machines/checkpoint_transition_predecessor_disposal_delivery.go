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

func transitionPredecessorDisposalNode(ctx context.Context, tx *sql.Tx, leaf *x509.Certificate, id string) (CheckpointOperation, TransitionPredecessorDisposalOperation, error) {
	op, err := readTransitionPredecessorDisposal(ctx, tx, id)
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
	op, err = readTransitionPredecessorDisposal(ctx, tx, id)
	return cp, op, err
}
func (s *Store) prepareTransitionPredecessorDisposal(ctx context.Context, leaf *x509.Certificate, operation, hash string) (hostruntime.TransitionPredecessorDisposalPreparationRequest, executiongrant.Grant, error) {
	var q hostruntime.TransitionPredecessorDisposalPreparationRequest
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
	cp, op, err := transitionPredecessorDisposalNode(ctx, tx, leaf, operation)
	if err != nil {
		return q, grant, err
	}
	if op.Command.SHA256() != hash {
		return q, grant, ErrConflict
	}
	if _, err = transitionPredecessorDisposalPending(ctx, tx, cp, op); err != nil {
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
		q = hostruntime.TransitionPredecessorDisposalPreparationRequest{Version: 1, Command: op.Command, IssuedAt: now, ExpiresAt: now.Add(9 * time.Minute)}
		if !q.Valid() {
			return q, grant, ErrConflict
		}
		raw, _ = json.Marshal(q)
		if _, err = tx.ExecContext(ctx, `UPDATE checkpoint_transition_lifecycle SET preparation_request=$2 WHERE operation_id=$1`, operation, string(raw)); err != nil {
			return q, grant, err
		}
	}
	grant, err = s.signer.SignCheckpoint(executiongrant.CheckpointTransitionPredecessorDisposalPrepareScope, q.SHA256(), cp.NodeID, op.Command.Transition.Identity.NodeGenerationSHA256, operation, now, q.ExpiresAt)
	if err != nil {
		return q, grant, err
	}
	if err = tx.Commit(); err != nil {
		return hostruntime.TransitionPredecessorDisposalPreparationRequest{}, executiongrant.Grant{}, err
	}
	return q, grant, nil
}

func (s *Store) authorizeTransitionPredecessorDisposal(ctx context.Context, leaf *x509.Certificate, input hostruntime.TransitionPredecessorDisposalExecution) (executiongrant.Grant, error) {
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
	cp, op, err := transitionPredecessorDisposalNode(ctx, tx, leaf, input.Command.OperationID)
	if err != nil {
		return grant, err
	}
	if op.Command.SHA256() != input.Command.SHA256() {
		return grant, ErrConflict
	}
	if _, err = transitionPredecessorDisposalPending(ctx, tx, cp, op); err != nil {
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
	var q hostruntime.TransitionPredecessorDisposalPreparationRequest
	p := input.Preparation
	if json.Unmarshal(raw, &q) != nil || !q.ValidAt(now) || q.Command.SHA256() != op.Command.SHA256() || p.RequestSHA256 != q.SHA256() || p.PreparedAt.Before(q.IssuedAt) || p.PreparedAt.After(now.Add(5*time.Second)) || !p.ExpiresAt.After(now) || p.ExpiresAt.After(q.ExpiresAt) {
		return grant, ErrConflict
	}
	grant, err = s.signTransitionLifecycle(ctx, tx, executiongrant.CheckpointTransitionPredecessorDisposalScope, cp.NodeID, op.Command.Transition.Identity.NodeGenerationSHA256, op.Command.OperationID, input.SHA256(), input, now, p.ExpiresAt)
	if err != nil {
		return grant, err
	}
	if err = tx.Commit(); err != nil {
		return executiongrant.Grant{}, err
	}
	return grant, nil
}

func (s *Store) completeTransitionPredecessorDisposal(ctx context.Context, leaf *x509.Certificate, input hostruntime.TransitionPredecessorDisposalResult) (TransitionPredecessorDisposalOperation, bool, error) {
	var zero TransitionPredecessorDisposalOperation
	if !input.ValidFor(input.Command) {
		return zero, false, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return zero, false, err
	}
	defer tx.Rollback()
	cp, op, err := transitionPredecessorDisposalNode(ctx, tx, leaf, input.Command.OperationID)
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
	if cp.ResumeCommand == nil || cp.ResumeCommand.SHA256() != op.Command.Transition.SHA256() || (cp.State != "transitioning" && cp.State != "transition_running" && cp.State != "transition_terminal") {
		return zero, false, ErrConflict
	}
	kind, budget, err := transitionPredecessorAllocation(ctx, tx, cp, op.Command)
	if err != nil {
		return zero, false, err
	}
	resume := op.Command.Retirement.Command.Resume.Identity.OperationID
	execution := hostruntime.TransitionPredecessorDisposalExecution{Command: input.Command, Preparation: input.Preparation}
	var raw []byte
	var authorized, until, now time.Time
	if err = tx.QueryRowContext(ctx, `SELECT execution,authorized_at,expires_at FROM checkpoint_transition_execution_grants WHERE operation_id=$1 AND execution_sha256=$2`, op.Command.OperationID, execution.SHA256()).Scan(&raw, &authorized, &until); err != nil {
		return zero, false, ErrConflict
	}
	var issued hostruntime.TransitionPredecessorDisposalExecution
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
	if kind == "checkpoint_initial" {
		changed, err := tx.ExecContext(ctx, `UPDATE machine_checkpoint_reservations SET disk_mib=disk_mib-$2 WHERE checkpoint_id=$1 AND released_at IS NULL AND disk_mib=3*$2`, cp.ID, budget)
		if err != nil {
			return zero, false, err
		}
		n, err := changed.RowsAffected()
		if err != nil || n != 1 {
			return zero, false, ErrConflict
		}
	}
	body, _ := json.Marshal(input)
	if _, err = tx.ExecContext(ctx, `UPDATE checkpoint_transition_lifecycle SET result=$2,completed_at=$3 WHERE operation_id=$1 AND result IS NULL`, op.Command.OperationID, string(body), input.CompletedAt); err != nil {
		return zero, false, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO checkpoint_resume_copy_releases(resume_operation_id,checkpoint_id,release_operation_id,copy_disk_mib,receipt,completed_at) VALUES($1,$2,$3,$4,$5,$6)`, resume, cp.ID, op.Command.OperationID, op.Command.CopyBudgetMiB(), string(body), input.CompletedAt); err != nil {
		return zero, false, err
	}
	// The current transition's compute and copy allocations are untouched.
	// Only the exact historical retired copy is released by this physical proof.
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
