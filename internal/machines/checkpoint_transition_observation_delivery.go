package machines

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"time"
)

// AuthorizeCheckpointTransitionOwnershipObservation delivers one administrator-
// issued challenge without extending its lifetime or admitting another read.
func (s *Store) AuthorizeCheckpointTransitionOwnershipObservation(ctx context.Context, leaf *x509.Certificate, challenge, hash string) (hostruntime.TransitionOwnershipObservationRequest, executiongrant.Grant, error) {
	var q hostruntime.TransitionOwnershipObservationRequest
	var grant executiongrant.Grant
	if !commandID.MatchString(challenge) || !commandHash.MatchString(hash) {
		return q, grant, ErrInvalid
	}
	if s.signer == nil {
		return q, grant, ErrNoCapacity
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return q, grant, e
	}
	defer tx.Rollback()
	var checkpointID string
	if e = tx.QueryRowContext(ctx, `SELECT a.checkpoint_id FROM checkpoint_transition_owner_observations o JOIN checkpoint_resume_attempts a ON a.operation_id=o.resume_operation_id WHERE o.challenge_id=$1`, challenge).Scan(&checkpointID); e != nil {
		return q, grant, nodeRecord(e)
	}
	cp, e := checkpointNode(ctx, tx, leaf, checkpointID)
	if e != nil {
		return q, grant, e
	}
	var issuer string
	var raw, result []byte
	if e = tx.QueryRowContext(ctx, `SELECT issuer_id,preparation_request,result FROM checkpoint_transition_owner_observations WHERE challenge_id=$1 FOR UPDATE`, challenge).Scan(&issuer, &raw, &result); e != nil {
		return q, grant, e
	}
	if json.Unmarshal(raw, &q) != nil || !q.Valid() || q.ChallengeID != challenge || q.SHA256() != hash || len(result) > 0 {
		return q, grant, ErrConflict
	}
	current, e := transitionRecoveryCurrent(ctx, tx, cp, issuer)
	if e != nil {
		return q, grant, e
	}
	if cp.State != "transition_running" || current.Result == nil || !sameCheckpointJSON(current.Result, q.Resume) {
		return q, grant, ErrConflict
	}

	var accepted bool
	if e = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM checkpoint_transition_owner_observations WHERE resume_operation_id=$1 AND result IS NOT NULL)`, current.Command.OperationID).Scan(&accepted); e != nil {
		return q, grant, e
	}
	if accepted {
		return q, grant, ErrConflict
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return q, grant, e
	}
	if !q.ValidAt(now.UTC()) {
		return q, grant, ErrConflict
	}
	grant, e = s.signer.SignCheckpoint(executiongrant.CheckpointTransitionOwnershipObservationScope, q.SHA256(), cp.NodeID, current.Command.NodeGeneration, current.Command.OperationID, q.IssuedAt, q.ExpiresAt)
	if e != nil {
		return q, grant, e
	}
	if e = tx.Commit(); e != nil {
		return hostruntime.TransitionOwnershipObservationRequest{}, executiongrant.Grant{}, e
	}
	return q, grant, nil
}
