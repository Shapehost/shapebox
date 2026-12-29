package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"errors"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// authorizeDamageInspection signs one response to the helper challenge.
// It has no production delivery route. The caller supplies
// no diagnoses, periods, assignment, generation or timestamps.
func (s *Store) authorizeDamageInspection(ctx context.Context, leaf *x509.Certificate, id, receipt, challenge string) (hostruntime.CheckpointDamageInspection, executiongrant.Grant, error) {
	var zero hostruntime.CheckpointDamageInspection
	var none executiongrant.Grant
	if s.signer == nil {
		return zero, none, ErrNoCapacity
	}
	if !commandID.MatchString(id) || !commandHash.MatchString(receipt) || !commandID.MatchString(challenge) {
		return zero, none, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return zero, none, err
	}
	defer tx.Rollback()
	r, err := checkpointNode(ctx, tx, leaf, id)
	if err != nil {
		return zero, none, err
	}
	f, err := scanCheckpointDamageFence(tx.QueryRowContext(ctx, `SELECT `+checkpointDamageFenceColumns+` FROM checkpoint_damage_fences WHERE checkpoint_id=$1 FOR UPDATE`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return zero, none, ErrConflict
	}
	if err != nil {
		return zero, none, err
	}
	if f.Result == nil || f.Result.SHA256() != receipt || f.OperatorDisposal || f.Deletion != "" || f.recoveryOperation != "" ||
		r.State != "damage_fenced" || r.ResumeReceipt != nil || r.AbortCommand != nil || r.AbortReceipt != nil || r.RefusalObservation != nil ||
		r.CleanupCommand != nil || r.CleanupReceipt != nil || r.SuspendCommand == nil || r.SuspendReceipt == nil || !r.SuspendReceipt.ValidFor(*r.SuspendCommand) ||
		!checkpoint.DamageSourceExitMatches(f.Result.Diagnosis, r.SuspendReceipt.Manifest, r.SuspendReceipt.SourceExit) {
		return zero, none, ErrConflict
	}
	if err = checkpointDamageFenceBound(ctx, tx, r, f); err != nil {
		return zero, none, err
	}
	m, err := scanMachine(tx.QueryRowContext(ctx, `SELECT `+machineColumns+` FROM machines WHERE id=$1`, r.MachineID))
	if err != nil {
		return zero, none, err
	}
	state := "checkpoint_lost"
	if f.Notice.DiskDataPreserved {
		state = "checkpoint_damaged"
	}
	if m.ProjectID != r.ProjectID || m.NodeID != r.NodeID || m.DesiredState != "suspended" || m.ObservedState != state ||
		!damageResumeAssigned(m, r.ResumeCommand) || m.NodeGenerationSHA256 != f.Command.Resume().Identity.NodeGenerationSHA256 {
		return zero, none, ErrConflict
	}
	var current bool
	if err = tx.QueryRowContext(ctx, `SELECT COALESCE(reported_generation=$2,false) FROM nodes WHERE id=$1`, r.NodeID, m.NodeGenerationSHA256).Scan(&current); err != nil {
		return zero, none, err
	}
	if !current {
		return zero, none, ErrConflict
	}
	if err = checkpointColdSameBoot(ctx, tx, r.NodeID, r.SuspendReceipt.Manifest.Compatibility); err != nil {
		return zero, none, err
	}
	if err = lockCheckpointReservations(ctx, tx, r, *r.ResumeCommand, false); err != nil {
		return zero, none, err
	}
	history, err := checkpointDamageHistory(ctx, tx, f)
	if err != nil {
		return zero, none, err
	}
	policy := s.checkpointDamagePolicy().WithDefaults()
	diagnoses := make([]checkpoint.DamageDiagnosis, len(history))
	for i, o := range history {
		diagnoses[i] = o.Diagnosis
	}
	if !checkpoint.DamageEvidenceHistory(f.Result.Diagnosis, diagnoses, policy) {
		return zero, none, ErrConflict
	}
	var now time.Time
	if err = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return zero, none, err
	}
	now = now.UTC()
	c := hostruntime.CheckpointDamageInspection{Fence: *f.Result, History: history, Policy: policy, Challenge: challenge, IssuedAt: now, ExpiresAt: now.Add(30 * time.Second)}
	hash := c.SHA256()
	if hash == "" {
		return zero, none, ErrConflict
	}
	g, err := s.signer.SignCheckpoint(executiongrant.CheckpointDamageEvidenceScope, hash, r.NodeID, m.NodeGenerationSHA256, f.OperationID, now, c.ExpiresAt)
	if err != nil {
		return zero, none, err
	}
	if err = tx.Commit(); err != nil {
		return zero, none, err
	}
	// Waiting for commit can consume the whole grant window.
	if err = ctx.Err(); err != nil {
		return zero, none, err
	}
	if !inspectionGrantCurrent(g, time.Now()) {
		return zero, none, ErrConflict
	}
	return c, g, nil
}

// A response may leave the issuer only inside its signed time window.
func inspectionGrantCurrent(g executiongrant.Grant, now time.Time) bool {
	return !now.Before(g.Payload.IssuedAt) && now.Before(g.Payload.ExpiresAt)
}
