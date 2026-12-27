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

// recordDamageStartup retains historical evidence only. Keep the pending
// operation, suspended assignment and all charges until reconciliation.
// Retrying a lost reply must not require another execution grant.
func (s *Store) recordDamageStartup(ctx context.Context, leaf *x509.Certificate, r hostruntime.CheckpointDamageRecoveryResult) (bool, error) {
	c := r.Command
	if !r.ValidFor(c) {
		return false, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	source := c.Candidate.Fence.Command.Resume().Manifest.Source
	node := source.NodeID
	if err = authenticate(ctx, tx, leaf, node); err != nil {
		return false, err
	}
	// The reboot guard takes this lock on update. Follow the normal
	// machine, fence, operation order even on an exact retry.
	var machine string
	err = tx.QueryRowContext(ctx, `SELECT id FROM machines WHERE id=$1 AND project_id=$2 FOR SHARE`, source.MachineID, source.ProjectID).Scan(&machine)
	if errors.Is(err, sql.ErrNoRows) {
		return false, ErrUnauthorized
	}
	if err != nil {
		return false, err
	}
	op, hash := c.Candidate.Identity.OperationID, c.SHA256()
	var command, prior []byte
	var authorized sql.NullTime
	var now time.Time
	err = tx.QueryRowContext(ctx, `SELECT recovery_command,recovery_result,recovery_authorized_at,clock_timestamp()
 FROM checkpoint_damage_fences WHERE recovery_operation_id=$1 AND recovery_sha256=$2 AND node_id=$3 AND machine_id=$4 AND project_id=$5 FOR UPDATE`, op, hash, node, machine, source.ProjectID).Scan(&command, &prior, &authorized, &now)
	if errors.Is(err, sql.ErrNoRows) {
		return false, ErrUnauthorized
	}
	if err != nil {
		return false, err
	}
	var envelope damageRecoveryEnvelope
	if !authorized.Valid || r.Status.StartedAt.Before(authorized.Time) || decodeStrictJSON(command, &envelope) != nil ||
		!sameCheckpointJSON(envelope.Recovery, c) || envelope.Machine.OperationID != op || envelope.Machine.NodeID != node ||
		envelope.Machine.canonicalSHA256() != c.MachineCommandSHA256 {
		return false, ErrConflict
	}
	if prior != nil {
		var saved hostruntime.CheckpointDamageRecoveryResult
		if decodeStrictJSON(prior, &saved) != nil || !sameCheckpointJSON(saved, r) {
			return false, ErrConflict
		}
		if err = authenticate(ctx, tx, leaf, node); err != nil {
			return false, err
		}
		return confirmedResult(true, tx.Commit())
	}
	if r.CompletedAt.After(now) {
		return false, ErrConflict
	}
	var pending string
	err = tx.QueryRowContext(ctx, `SELECT id FROM operations WHERE id=$1 AND action='machine.checkpoint.damage-recover' AND status='pending' AND project_id=$2 FOR UPDATE`, op, source.ProjectID).Scan(&pending)
	if errors.Is(err, sql.ErrNoRows) {
		return false, ErrConflict
	}
	if err != nil {
		return false, err
	}
	if err = authenticate(ctx, tx, leaf, node); err != nil {
		return false, err
	}
	body, err := json.Marshal(r)
	if err != nil {
		return false, err
	}
	var stored []byte
	err = tx.QueryRowContext(ctx, `UPDATE checkpoint_damage_fences SET recovery_result=$3::jsonb,recovery_recorded_at=clock_timestamp()
 WHERE recovery_operation_id=$1 AND recovery_sha256=$2 AND recovery_result IS NULL RETURNING recovery_result`, op, hash, string(body)).Scan(&stored)
	if errors.Is(err, sql.ErrNoRows) {
		return false, ErrConflict
	}
	if err != nil {
		return false, err
	}
	var saved hostruntime.CheckpointDamageRecoveryResult
	if decodeStrictJSON(stored, &saved) != nil || !sameCheckpointJSON(saved, r) {
		return false, ErrConflict
	}
	return confirmedResult(false, tx.Commit())
}
