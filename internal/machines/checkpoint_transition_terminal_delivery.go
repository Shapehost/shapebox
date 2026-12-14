package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"time"
)

func transitionTerminalNode(ctx context.Context, tx *sql.Tx, leaf *x509.Certificate, id string) (CheckpointOperation, TransitionTerminalOperation, error) {
	op, err := readTransitionTerminal(ctx, tx, id)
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
	op, err = readTransitionTerminal(ctx, tx, id)
	return cp, op, err
}
func (s *Store) prepareTransitionTerminal(ctx context.Context, leaf *x509.Certificate, operation, hash string) (hostruntime.TransitionTerminalPreparationRequest, executiongrant.Grant, error) {
	var q hostruntime.TransitionTerminalPreparationRequest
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
	cp, op, err := transitionTerminalNode(ctx, tx, leaf, operation)
	if err != nil {
		return q, grant, err
	}
	if op.Command.SHA256() != hash {
		return q, grant, ErrConflict
	}
	if _, err = transitionTerminalPending(ctx, tx, cp, op); err != nil {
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
		q = hostruntime.TransitionTerminalPreparationRequest{Version: 1, Command: op.Command, IssuedAt: now, ExpiresAt: now.Add(9 * time.Minute)}
		if !q.Valid() {
			return q, grant, ErrConflict
		}
		raw, _ = json.Marshal(q)
		if _, err = tx.ExecContext(ctx, `UPDATE checkpoint_transition_lifecycle SET preparation_request=$2 WHERE operation_id=$1`, operation, string(raw)); err != nil {
			return q, grant, err
		}
	}
	grant, err = s.signer.SignCheckpoint(executiongrant.CheckpointTransitionTerminalPrepareScope, q.SHA256(), cp.NodeID, op.Command.Resume.Identity.NodeGenerationSHA256, operation, now, q.ExpiresAt)
	if err != nil {
		return q, grant, err
	}
	if err = tx.Commit(); err != nil {
		return hostruntime.TransitionTerminalPreparationRequest{}, executiongrant.Grant{}, err
	}
	return q, grant, nil
}

// The ledger never refreshes an existing execution's expiry. Every runtime scope
// signs a distinct validated DTO hash after its own current-authority checks.
func (s *Store) signTransitionLifecycle(ctx context.Context, tx *sql.Tx, scope, node, generation, operation, hash string, execution any, now, deadline time.Time) (executiongrant.Grant, error) {
	var zero executiongrant.Grant
	var authorized, until time.Time
	var same bool
	raw, err := json.Marshal(execution)
	if err != nil || len(raw) > 1<<20 {
		return zero, ErrInvalid
	}
	err = tx.QueryRowContext(ctx, `SELECT execution=$3::jsonb,authorized_at,expires_at FROM checkpoint_transition_execution_grants WHERE operation_id=$1 AND execution_sha256=$2`, operation, hash, string(raw)).Scan(&same, &authorized, &until)
	if errors.Is(err, sql.ErrNoRows) {
		var count int
		if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM checkpoint_transition_execution_grants WHERE operation_id=$1`, operation).Scan(&count); err != nil {
			return zero, err
		}
		if count >= 16 {
			return zero, ErrConflict
		}
		authorized = now
		until = now.Add(30 * time.Second)
		if deadline.Before(until) {
			until = deadline
		}
		if !until.After(now) {
			return zero, ErrConflict
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO checkpoint_transition_execution_grants(operation_id,execution_sha256,execution,authorized_at,expires_at) VALUES($1,$2,$3,$4,$5)`, operation, hash, string(raw), authorized, until); err != nil {
			return zero, err
		}
	} else if err != nil {
		return zero, err
	} else if !same {
		return zero, ErrConflict
	}
	if !now.Before(until) {
		return zero, ErrConflict
	}
	return s.signer.SignCheckpoint(scope, hash, node, generation, operation, authorized.UTC(), until.UTC())
}
func (s *Store) authorizeTransitionTerminal(ctx context.Context, leaf *x509.Certificate, input hostruntime.TransitionTerminalExecution) (executiongrant.Grant, error) {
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
	cp, op, err := transitionTerminalNode(ctx, tx, leaf, input.Command.OperationID)
	if err != nil {
		return grant, err
	}
	if op.Command.SHA256() != input.Command.SHA256() {
		return grant, ErrConflict
	}
	if _, err = transitionTerminalPending(ctx, tx, cp, op); err != nil {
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
	var q hostruntime.TransitionTerminalPreparationRequest
	p := input.Preparation
	if json.Unmarshal(raw, &q) != nil || !q.ValidAt(now) || q.Command.SHA256() != op.Command.SHA256() || p.RequestSHA256 != q.SHA256() || p.PreparedAt.Before(q.IssuedAt) || p.PreparedAt.After(now.Add(5*time.Second)) || !p.ExpiresAt.After(now) || p.ExpiresAt.After(q.ExpiresAt) {
		return grant, ErrConflict
	}
	grant, err = s.signTransitionLifecycle(ctx, tx, executiongrant.CheckpointTransitionTerminalScope, cp.NodeID, op.Command.Resume.Identity.NodeGenerationSHA256, op.Command.OperationID, input.SHA256(), input, now, p.ExpiresAt)
	if err != nil {
		return grant, err
	}
	if err = tx.Commit(); err != nil {
		return executiongrant.Grant{}, err
	}
	return grant, nil
}

func (s *Store) completeTransitionTerminal(ctx context.Context, leaf *x509.Certificate, input hostruntime.TransitionTerminalResult) (TransitionTerminalOperation, bool, error) {
	var zero TransitionTerminalOperation
	if !input.ValidFor(input.Command) {
		return zero, false, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return zero, false, err
	}
	defer tx.Rollback()
	cp, op, err := transitionTerminalNode(ctx, tx, leaf, input.Command.OperationID)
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
	if cp.State != "transition_terminal" || cp.ResumeCommand == nil || cp.ResumeCommand.SHA256() != op.Command.Resume.SHA256() {
		return zero, false, ErrConflict
	}
	r, err := readTransitionOperation(ctx, tx, op.Command.Resume.Identity.OperationID)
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
	execution := hostruntime.TransitionTerminalExecution{Command: input.Command, Preparation: input.Preparation}
	if err = tx.QueryRowContext(ctx, `SELECT execution,authorized_at,expires_at FROM checkpoint_transition_execution_grants WHERE operation_id=$1 AND execution_sha256=$2`, op.Command.OperationID, execution.SHA256()).Scan(&raw, &authorized, &until); err != nil {
		return zero, false, ErrConflict
	}
	var issued hostruntime.TransitionTerminalExecution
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
