package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// requestTransitionOwnershipObservation authorizes only a protected read. It
// neither changes desired state nor releases compute, copies, or source storage.
func (s *Store) requestTransitionOwnershipObservation(ctx context.Context, actor, project, checkpointID string) (hostruntime.TransitionOwnershipObservationRequest, executiongrant.Grant, error) {
	var q hostruntime.TransitionOwnershipObservationRequest
	var grant executiongrant.Grant
	if !text(actor, 128) || !text(project, 128) || !commandID.MatchString(checkpointID) {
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
	if err = admin(ctx, tx, actor); err != nil {
		return q, grant, err
	}
	if err = member(ctx, tx, actor, project, true); err != nil {
		return q, grant, err
	}
	var pool, node, machine string
	if err = tx.QueryRowContext(ctx, `SELECT pool FROM project_quotas WHERE project_id=$1 FOR UPDATE`, project).Scan(&pool); err != nil {
		return q, grant, err
	}
	if err = tx.QueryRowContext(ctx, `SELECT node_id,machine_id FROM machine_checkpoints WHERE id=$1 AND project_id=$2`, checkpointID, project).Scan(&node, &machine); err != nil {
		return q, grant, ErrUnauthorized
	}
	if err = tx.QueryRowContext(ctx, `SELECT id FROM nodes WHERE id=$1 FOR UPDATE`, node).Scan(&node); err != nil {
		return q, grant, err
	}
	if err = tx.QueryRowContext(ctx, `SELECT id FROM machines WHERE id=$1 FOR UPDATE`, machine).Scan(&machine); err != nil {
		return q, grant, err
	}
	if err = rebootUnfenced(ctx, tx, machine); err != nil {
		return q, grant, err
	}
	cp, err := scanCheckpoint(tx.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE id=$1 FOR UPDATE`, checkpointID))
	if err != nil {
		return q, grant, err
	}
	r, err := transitionRecoveryCurrent(ctx, tx, cp, actor)
	if err != nil {
		return q, grant, err
	}
	if cp.State != "transition_running" || r.Result == nil {
		return q, grant, ErrConflict
	}
	var accepted bool
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM checkpoint_transition_owner_observations WHERE resume_operation_id=$1 AND result IS NOT NULL)`, r.Command.OperationID).Scan(&accepted); err != nil {
		return q, grant, err
	}
	if accepted {
		return q, grant, ErrConflict
	}
	challenge, err := id()
	if err != nil {
		return q, grant, err
	}
	var now time.Time
	if err = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return q, grant, err
	}
	now = now.UTC()
	q = hostruntime.TransitionOwnershipObservationRequest{Version: 1, ChallengeID: challenge, Resume: *r.Result, IssuedAt: now, ExpiresAt: now.Add(30 * time.Second)}
	if !q.Valid() {
		return q, grant, ErrConflict
	}
	raw, _ := json.Marshal(q)
	if _, err = tx.ExecContext(ctx, `INSERT INTO checkpoint_transition_owner_observations(challenge_id,resume_operation_id,issuer_id,preparation_request) VALUES($1,$2,$3,$4)`, challenge, r.Command.OperationID, actor, string(raw)); err != nil {
		return q, grant, err
	}
	grant, err = s.signer.SignCheckpoint(executiongrant.CheckpointTransitionOwnershipObservationScope, q.SHA256(), cp.NodeID, r.Command.NodeGeneration, r.Command.OperationID, now, q.ExpiresAt)
	if err != nil {
		return q, grant, err
	}
	// SEC-07 (audit design §2.2, checkpoint.transition.*): the read changes no
	// state, but the grant is step-up administrator authority for a helper
	// read on the host, so its issue is recorded as the last step. A grant
	// that cannot be recorded is never returned.
	if err = audit.RecordAndCommit(ctx, tx, audit.Admin(actor, "checkpoint.transition.observe", audit.OutcomeAccepted).Target(project, machine).Operation(r.Command.OperationID).With("checkpoint_id", checkpointID, "challenge_id", challenge)); err != nil {
		return hostruntime.TransitionOwnershipObservationRequest{}, executiongrant.Grant{}, err
	}
	return q, grant, nil
}

func (s *Store) completeTransitionOwnershipObservation(ctx context.Context, leaf *x509.Certificate, result hostruntime.TransitionOwnershipObservationResult) (bool, error) {
	q := result.Request
	if s.signer == nil {
		return false, ErrNoCapacity
	}
	// The request is compared with the CP-retained preparation below.
	if !s.verifyRetainedGrant(func(key string) bool { return result.ValidForIssuer(q, key) }) {
		return false, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	cp, err := checkpointNode(ctx, tx, leaf, q.Resume.Command.Manifest.CheckpointID)
	if err != nil {
		return false, err
	}
	var issuer string
	var raw, completed []byte
	if err = tx.QueryRowContext(ctx, `SELECT issuer_id,preparation_request,result FROM checkpoint_transition_owner_observations WHERE challenge_id=$1 AND resume_operation_id=$2 FOR UPDATE`, q.ChallengeID, q.Resume.Command.Identity.OperationID).Scan(&issuer, &raw, &completed); err != nil {
		return false, err
	}
	var stored hostruntime.TransitionOwnershipObservationRequest
	if json.Unmarshal(raw, &stored) != nil || !sameCheckpointJSON(stored, q) {
		return false, ErrConflict
	}
	r, err := transitionRecoveryCurrent(ctx, tx, cp, issuer)
	if err != nil {
		return false, err
	}
	if r.Result == nil || !sameCheckpointJSON(r.Result, q.Resume) {
		return false, ErrConflict
	}
	if len(completed) > 0 {
		var old hostruntime.TransitionOwnershipObservationResult
		if json.Unmarshal(completed, &old) != nil || !sameCheckpointJSON(old, result) {
			return false, ErrConflict
		}
		if err = tx.Commit(); err != nil {
			return false, err
		}
		return true, nil
	}
	if cp.State != "transition_running" {
		return false, ErrConflict
	}
	var now time.Time
	if err = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return false, err
	}
	now = now.UTC()
	if !q.ValidAt(now) || result.ObservedAt.After(now.Add(5*time.Second)) {
		return false, ErrConflict
	}
	// The historical signature must also name an actually issued immutable launch
	// interval. A syntactically valid observation cannot invent launch authority.
	g := result.ExecutionGrant.Payload
	var recorded bool
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM checkpoint_transition_execution_grants WHERE operation_id=$1 AND execution_sha256=$2 AND authorized_at=$3 AND expires_at=$4)`, r.Command.OperationID, q.Resume.ExecutionSHA256, g.IssuedAt, g.ExpiresAt).Scan(&recorded); err != nil {
		return false, err
	}
	if !recorded {
		return false, ErrConflict
	}
	var prior []byte
	err = tx.QueryRowContext(ctx, `SELECT result FROM checkpoint_transition_owner_observations WHERE resume_operation_id=$1 AND result IS NOT NULL`, r.Command.OperationID).Scan(&prior)
	if err == nil {
		return false, ErrConflict
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	body, _ := json.Marshal(result)
	if _, err = tx.ExecContext(ctx, `UPDATE checkpoint_transition_owner_observations SET result=$2,completed_at=$3 WHERE challenge_id=$1`, q.ChallengeID, string(body), now); err != nil {
		return false, err
	}
	return false, tx.Commit()
}
