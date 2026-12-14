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

func transitionAmbiguousNode(ctx context.Context, tx *sql.Tx, leaf *x509.Certificate, id string) (CheckpointOperation, TransitionAmbiguousOperation, error) {
	op, err := readTransitionAmbiguous(ctx, tx, id)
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
	op, err = readTransitionAmbiguous(ctx, tx, id)
	return cp, op, err
}
func (s *Store) prepareTransitionAmbiguous(ctx context.Context, leaf *x509.Certificate, operation, hash string) (hostruntime.TransitionAmbiguousPreparationRequest, executiongrant.Grant, error) {
	var q hostruntime.TransitionAmbiguousPreparationRequest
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
	cp, op, err := transitionAmbiguousNode(ctx, tx, leaf, operation)
	if err != nil {
		return q, grant, err
	}
	if op.Command.SHA256() != hash {
		return q, grant, ErrConflict
	}
	if _, err = transitionAmbiguousPending(ctx, tx, cp, op); err != nil {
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
		q = hostruntime.TransitionAmbiguousPreparationRequest{Version: 1, Command: op.Command, IssuedAt: now, ExpiresAt: now.Add(9 * time.Minute)}
		if !q.Valid() {
			return q, grant, ErrConflict
		}
		raw, _ = json.Marshal(q)
		if _, err = tx.ExecContext(ctx, `UPDATE checkpoint_transition_lifecycle SET preparation_request=$2 WHERE operation_id=$1`, operation, string(raw)); err != nil {
			return q, grant, err
		}
	}
	grant, err = s.signer.SignCheckpoint(executiongrant.CheckpointTransitionAmbiguousPrepareScope, q.SHA256(), cp.NodeID, op.Command.Execution.Request.Command.Identity.NodeGenerationSHA256, operation, now, q.ExpiresAt)
	if err != nil {
		return q, grant, err
	}
	if err = tx.Commit(); err != nil {
		return hostruntime.TransitionAmbiguousPreparationRequest{}, executiongrant.Grant{}, err
	}
	return q, grant, nil
}

// The ledger never refreshes an existing execution's expiry. Every runtime scope
// signs a distinct validated DTO hash after its own current-authority checks.
func (s *Store) authorizeTransitionAmbiguous(ctx context.Context, leaf *x509.Certificate, input hostruntime.TransitionAmbiguousExecution) (executiongrant.Grant, error) {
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
	cp, op, err := transitionAmbiguousNode(ctx, tx, leaf, input.Command.OperationID)
	if err != nil {
		return grant, err
	}
	if op.Command.SHA256() != input.Command.SHA256() {
		return grant, ErrConflict
	}
	if _, err = transitionAmbiguousPending(ctx, tx, cp, op); err != nil {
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
	var q hostruntime.TransitionAmbiguousPreparationRequest
	p := input.Preparation
	if json.Unmarshal(raw, &q) != nil || !q.ValidAt(now) || q.Command.SHA256() != op.Command.SHA256() || p.RequestSHA256 != q.SHA256() || p.PreparedAt.Before(q.IssuedAt) || p.PreparedAt.After(now.Add(5*time.Second)) || !p.ExpiresAt.After(now) || p.ExpiresAt.After(q.ExpiresAt) {
		return grant, ErrConflict
	}
	grant, err = s.signTransitionLifecycle(ctx, tx, executiongrant.CheckpointTransitionAmbiguousScope, cp.NodeID, op.Command.Execution.Request.Command.Identity.NodeGenerationSHA256, op.Command.OperationID, input.SHA256(), input, now, p.ExpiresAt)
	if err != nil {
		return grant, err
	}
	if err = tx.Commit(); err != nil {
		return executiongrant.Grant{}, err
	}
	return grant, nil
}

func (s *Store) completeTransitionAmbiguous(ctx context.Context, leaf *x509.Certificate, input hostruntime.TransitionAmbiguousResult) (TransitionAmbiguousOperation, bool, error) {
	var zero TransitionAmbiguousOperation
	if !input.ValidFor(input.Command) {
		return zero, false, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return zero, false, err
	}
	defer tx.Rollback()
	cp, op, err := transitionAmbiguousNode(ctx, tx, leaf, input.Command.OperationID)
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
	// A completed physical observation remains reportable after issuer revocation.
	// Only exact issued execution and current attempt are consumed here.
	if cp.State != "transition_terminal" || cp.ResumeCommand == nil || cp.ResumeCommand.SHA256() != op.Command.Execution.Request.Command.SHA256() {
		return zero, false, ErrConflict
	}
	r, err := readTransitionOperation(ctx, tx, op.Command.Execution.Request.Command.Identity.OperationID)
	if err != nil {
		return zero, false, err
	}
	if op.Command.ExpectedOwnership.SHA256() != transitionExpectedOwner(r).SHA256() {
		return zero, false, ErrConflict
	}
	var current bool
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM machines WHERE id=$1 AND current_operation_id=$2 AND assignment_id=$3 AND generation=$4 AND desired_state<>'reboot_fenced')`, cp.MachineID, r.Command.OperationID, r.Command.AssignmentID, r.Command.Generation).Scan(&current); err != nil {
		return zero, false, err
	}
	if !current {
		return zero, false, ErrConflict
	}
	var raw []byte
	var authorized, until, now time.Time
	execution := hostruntime.TransitionAmbiguousExecution{Command: input.Command, Preparation: input.Preparation}
	if err = tx.QueryRowContext(ctx, `SELECT execution,authorized_at,expires_at FROM checkpoint_transition_execution_grants WHERE operation_id=$1 AND execution_sha256=$2`, op.Command.OperationID, execution.SHA256()).Scan(&raw, &authorized, &until); err != nil {
		return zero, false, ErrConflict
	}
	var issued hostruntime.TransitionAmbiguousExecution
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
	var done bool
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM checkpoint_transition_lifecycle WHERE resume_operation_id=$1 AND kind IN ('dead_exit','never_launched','ambiguous') AND result IS NOT NULL)`, r.Command.OperationID).Scan(&done); err != nil {
		return zero, false, err
	}
	if done {
		return zero, false, ErrConflict
	}
	body, _ := json.Marshal(input)
	if _, err = tx.ExecContext(ctx, `UPDATE checkpoint_transition_lifecycle SET result=$2,completed_at=$3 WHERE operation_id=$1 AND result IS NULL`, op.Command.OperationID, string(body), input.CompletedAt); err != nil {
		return zero, false, err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE machines SET desired_state='suspended',desired_revision=desired_revision+1,observed_state='suspended',observed_at=$2,observed_revision=observed_revision+1 WHERE id=$1`, cp.MachineID, input.CompletedAt); err != nil {
		return zero, false, err
	}
	// No reservation update: target-copy and compute debt remain held until exact
	// physical disposal/collection/full cleanup. Observed byte counts never shrink it.
	var revision int64
	if err = tx.QueryRowContext(ctx, `UPDATE operations SET status='succeeded',revision=revision+1,observed_state=$2 WHERE id=$1 RETURNING revision`, op.Command.OperationID, string(body)).Scan(&revision); err != nil {
		return zero, false, err
	}
	if err = observationEvent(ctx, tx, op.Command.OperationID, "operation.transitioned", revision, body); err != nil {
		return zero, false, err
	}
	if r.Result == nil {
		if err = tx.QueryRowContext(ctx, `UPDATE operations SET status='canceled',revision=revision+1,observed_state=$2 WHERE id=$1 RETURNING revision`, r.Command.OperationID, string(body)).Scan(&revision); err != nil {
			return zero, false, err
		}
		if err = observationEvent(ctx, tx, r.Command.OperationID, "operation.transitioned", revision, body); err != nil {
			return zero, false, err
		}
	}
	op.Result = &input
	return confirmedRelease(op, false, tx.Commit())
}
