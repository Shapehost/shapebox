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

// RecordDamageStartup retains historical evidence only. Keep the pending
// operation, suspended assignment and all charges until reconciliation.
// Retrying a lost reply must not require another execution grant.
func (s *Store) RecordDamageStartup(ctx context.Context, leaf *x509.Certificate, r hostruntime.CheckpointDamageRecoveryResult) (bool, error) {
	c := r.Command
	if !r.ValidFor(c) {
		return false, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	manifest := c.Candidate.Fence.Command.Resume().Manifest
	source := manifest.Source
	// Resolve ownership from the retained checkpoint before locking any
	// machine named by the submitted result.
	node, err := resolveNode(ctx, tx, leaf)
	if err != nil {
		return false, err
	}
	if err = authenticate(ctx, tx, leaf, node); err != nil {
		return false, err
	}
	var project, owner string
	err = tx.QueryRowContext(ctx, `SELECT project_id,machine_id FROM machine_checkpoints WHERE id=$1 AND node_id=$2`, manifest.CheckpointID, node).Scan(&project, &owner)
	if err != nil {
		return false, nodeRecord(err)
	}
	if node != source.NodeID || project != source.ProjectID || owner != source.MachineID {
		return false, ErrConflict
	}
	// The reboot guard takes this lock on update. Follow the normal
	// machine, fence, operation order even on an exact retry.
	var machine string
	err = tx.QueryRowContext(ctx, `SELECT id FROM machines WHERE id=$1 AND project_id=$2 AND node_id=$3 FOR SHARE`, source.MachineID, source.ProjectID, node).Scan(&machine)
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

// DamageStartupReceipt binds the historical startup observation to the
// complete runtime proof, including fields outside PersistentStatus.
type DamageStartupReceipt struct {
	ResultSHA256 string             `json:"result_sha256"`
	Observation  ObservationReceipt `json:"observation"`
}

// LookupDamageStartup returns only applied historical evidence. The node
// supplies the digest of its complete local result, never a new observation.
func (s *Store) LookupDamageStartup(ctx context.Context, leaf *x509.Certificate, op, h string) (DamageStartupReceipt, error) {
	var zero DamageStartupReceipt
	if !commandID.MatchString(op) || !commandHash.MatchString(h) {
		return zero, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return zero, err
	}
	defer tx.Rollback()
	node, err := resolveNode(ctx, tx, leaf)
	if err != nil {
		return zero, err
	}
	if err = authenticate(ctx, tx, leaf, node); err != nil {
		return zero, err
	}
	// Before application only the fence identifies the successor. A
	// foreign or unknown operation must give the same answer in either phase.
	var owned bool
	err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM machine_incarnations WHERE operation_id=$1 AND node_id=$2)
 OR EXISTS(SELECT 1 FROM checkpoint_damage_fences WHERE recovery_operation_id=$1 AND node_id=$2)`, op, node).Scan(&owned)
	if err != nil {
		return zero, err
	}
	if !owned {
		return zero, ErrUnauthorized
	}
	var raw, ack []byte
	var project, digest string
	err = tx.QueryRowContext(ctx, `SELECT f.recovery_result,o.receipt,f.project_id,f.recovery_sha256 FROM checkpoint_damage_fences f
 JOIN machine_runtime_observations o ON o.operation_id=f.recovery_operation_id AND o.report_key=o.operation_id AND o.node_id=f.node_id
 WHERE f.node_id=$1 AND f.recovery_operation_id=$2`, node, op).Scan(&raw, &ack, &project, &digest)
	if errors.Is(err, sql.ErrNoRows) {
		return zero, ErrConflict
	}
	if err != nil {
		return zero, err
	}
	var recorded hostruntime.CheckpointDamageRecoveryResult
	out := DamageStartupReceipt{ResultSHA256: h}
	if decodeStrictJSON(raw, &recorded) != nil || recorded.SHA256() != h || recorded.Status.OperationID != op || recorded.Status.CommandSHA256 != digest || decodeStrictJSON(ack, &out.Observation) != nil {
		return zero, ErrConflict
	}
	source := recorded.Command.Candidate.Fence.Command.Resume().Manifest.Source
	if source.ProjectID != project || source.NodeID != node {
		return zero, ErrConflict
	}
	if err = verifyDamageApplication(ctx, tx, project, op, digest); err != nil {
		return zero, err
	}
	if err = authenticate(ctx, tx, leaf, node); err != nil {
		return zero, err
	}
	return confirmedResult(out, tx.Commit())
}
