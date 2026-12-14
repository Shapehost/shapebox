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

// SelectCheckpointTransition returns the exact admitted command for an installed
// node. It supplies neither fresh launch authority nor current runtime evidence.
func (s *Store) SelectCheckpointTransition(ctx context.Context, leaf *x509.Certificate, checkpointID, hash string) (TransitionOperation, error) {
	var zero TransitionOperation
	if !commandID.MatchString(checkpointID) || !commandHash.MatchString(hash) {
		return zero, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return zero, err
	}
	defer tx.Rollback()
	cp, err := checkpointNode(ctx, tx, leaf, checkpointID)
	if err != nil {
		return zero, err
	}
	if cp.ResumeCommand == nil || cp.ResumeCommand.Version != 7 || cp.ResumeCommand.SHA256() != hash {
		if err = transitionCanceledRefusal(ctx, tx, cp.ID, hash); err != nil {
			return zero, err
		}
		return zero, ErrConflict
	}
	op, err := readTransitionOperation(ctx, tx, cp.ResumeCommand.OperationID)
	if err != nil {
		return zero, err
	}
	if err = tx.Commit(); err != nil {
		return zero, err
	}
	return op, nil
}

// LookupCheckpointTransitionAuthorization retrieves only an exact already-issued
// ledger entry. Its original interval is preserved even after expiry/revocation;
// this is evidence for recovery, never renewed execution authority.
func (s *Store) LookupCheckpointTransitionAuthorization(ctx context.Context, leaf *x509.Certificate, input hostruntime.TransitionResumeExecution) (executiongrant.Grant, bool, error) {
	var g executiongrant.Grant
	if !input.Valid() {
		return g, false, ErrInvalid
	}
	if s.signer == nil {
		return g, false, ErrNoCapacity
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return g, false, err
	}
	defer tx.Rollback()
	cp, err := checkpointNode(ctx, tx, leaf, input.Request.Command.Manifest.CheckpointID)
	if err != nil {
		return g, false, err
	}
	if cp.ResumeCommand == nil || cp.ResumeCommand.SHA256() != input.Request.Command.SHA256() {
		if err = transitionCanceledRefusal(ctx, tx, cp.ID, input.Request.Command.SHA256()); err != nil {
			return g, false, err
		}
		return g, false, ErrConflict
	}
	var raw []byte
	var at, until time.Time
	err = tx.QueryRowContext(ctx, `SELECT execution,authorized_at,expires_at FROM checkpoint_transition_execution_grants WHERE operation_id=$1 AND execution_sha256=$2`, input.Request.Command.Identity.OperationID, input.SHA256()).Scan(&raw, &at, &until)
	if errors.Is(err, sql.ErrNoRows) {
		return confirmedRelease(g, false, tx.Commit())
	}
	if err != nil {
		return g, false, err
	}
	var exact hostruntime.TransitionResumeExecution
	if json.Unmarshal(raw, &exact) != nil || !sameCheckpointJSON(exact, input) {
		return g, false, ErrConflict
	}
	c := input.Request.Command
	g, err = s.signer.SignCheckpoint(executiongrant.CheckpointTransitionResumeScope, input.SHA256(), c.Manifest.Source.NodeID, c.Identity.NodeGenerationSHA256, c.Identity.OperationID, at.UTC(), until.UTC())
	if err != nil {
		return g, false, err
	}
	if err = tx.Commit(); err != nil {
		return executiongrant.Grant{}, false, err
	}
	return g, true, nil
}
