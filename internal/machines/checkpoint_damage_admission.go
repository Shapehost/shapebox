package machines

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/shapehost/shapebox/internal/audit"
)

// reserveDamageRecovery retains the proposed successor privately. No
// incarnation or generic command is published. Only a dedicated delivery
// path can advance the pending operation. Keep this internal until then.
func (s *Store) reserveDamageRecovery(ctx context.Context, actor, project, key string, request damageRecoveryRequest) (_ string, _ bool, err error) {
	defer unknownIsUnauthorized(&err)
	if !text(key, 256) {
		return "", false, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", false, err
	}
	defer tx.Rollback()
	if err = authorizeDamageRequest(ctx, tx, actor, project, request); err != nil {
		return "", false, err
	}
	if _, err = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "checkpoint-damage-recover:"+project+":"+key); err != nil {
		return "", false, err
	}
	raw, err := json.Marshal(request)
	if err != nil {
		return "", false, err
	}
	hash := sha256.Sum256(raw)
	var op string
	var prior []byte
	err = tx.QueryRowContext(ctx, `SELECT id,request_sha256 FROM operations WHERE project_id=$1 AND action='machine.checkpoint.damage-recover' AND idempotency_key=$2`, project, key).Scan(&op, &prior)
	if err == nil {
		if !bytes.Equal(prior, hash[:]) {
			return "", false, ErrConflict
		}
		if err = verifyStoredDamageRecovery(ctx, tx, project, request, op); err != nil {
			return "", false, err
		}
		return confirmedRelease(op, true, tx.Commit())
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", false, err
	}
	candidate, err := lockedDamageCandidate(ctx, tx, project, request)
	if err != nil {
		return "", false, err
	}
	machine := request.MachineID
	if err = rebootUnfenced(ctx, tx, machine); err != nil {
		return "", false, err
	}
	checkpointID := candidate.Fence.Command.Resume().Manifest.CheckpointID
	r, err := scanCheckpoint(tx.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE id=$1`, checkpointID))
	if err != nil {
		return "", false, err
	}
	if r.ResumeCommand == nil {
		return "", false, ErrConflict
	}
	envelope, err := damageRecoveryFor(*r.ResumeCommand, candidate)
	if err != nil {
		return "", false, err
	}
	if !envelope.Recovery.FitsDamageJournal() {
		return "", false, ErrConflict
	}
	op = candidate.Identity.OperationID
	digest := envelope.Recovery.SHA256()
	body, err := json.Marshal(envelope)
	if err != nil {
		return "", false, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES($1,$2,'machine.checkpoint.damage-recover',$3,$4,$5)`, op, project, key, hash[:], string(raw)); err != nil {
		return "", false, err
	}
	var reserved string
	err = tx.QueryRowContext(ctx, `UPDATE checkpoint_damage_fences SET recovery_operation_id=$2,recovery_requested_by=$3,recovery_command=$4,recovery_sha256=$5,recovery_source_disk_mib=$6
WHERE checkpoint_id=$1 AND operation_id=$7 AND receipt IS NOT NULL AND deletion_operation_id IS NULL AND recovery_operation_id IS NULL RETURNING recovery_operation_id`, checkpointID, op, actor, string(body), digest, envelope.Machine.ReservedDiskMiB, request.FenceOperationID).Scan(&reserved)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, ErrConflict
	}
	if err != nil {
		return "", false, err
	}
	err = tx.QueryRowContext(ctx, `UPDATE machine_reservations SET compute_released_at=NULL WHERE machine_id=$1 AND released_at IS NULL AND compute_released_at IS NOT NULL AND disk_released_at IS NULL RETURNING machine_id`, machine).Scan(&reserved)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, ErrConflict
	}
	if err != nil {
		return "", false, err
	}
	if err = verifyStoredDamageRecovery(ctx, tx, project, request, op); err != nil {
		return "", false, err
	}
	event, err := json.Marshal(map[string]string{"machine_id": machine, "checkpoint_id": checkpointID, "command_sha256": digest})
	if err != nil {
		return "", false, err
	}
	if err = observationEvent(ctx, tx, op, "operation.requested", 0, event); err != nil {
		return "", false, err
	}
	return confirmedRelease(op, false, audit.RecordAndCommit(ctx, tx, operatorEvent(actor, false, "checkpoint.cold_recover", "machine.checkpoint.damage-recover", project, machine, op)))
}

// Replay never regenerates an assignment or retries capacity allocation.
func verifyStoredDamageRecovery(ctx context.Context, tx *sql.Tx, project string, request damageRecoveryRequest, op string) error {
	var raw []byte
	var digest string
	var held int64
	f, err := scanCheckpointDamageFence(tx.QueryRowContext(ctx, `SELECT `+checkpointDamageFenceColumns+`,recovery_command,recovery_sha256,recovery_source_disk_mib FROM checkpoint_damage_fences WHERE recovery_operation_id=$1 AND project_id=$2 AND machine_id=$3`, op, project, request.MachineID), &raw, &digest, &held)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrConflict
	}
	if err != nil {
		return err
	}
	var e damageRecoveryEnvelope
	if f.Result == nil || f.OperationID != request.FenceOperationID || json.Unmarshal(raw, &e) != nil || e.Recovery.SHA256() != digest || e.Machine.OperationID != op || e.Machine.ReservedDiskMiB != held || e.Recovery.Candidate.Source != request.Source || e.Recovery.Candidate.FenceSHA256 != f.Result.SHA256() {
		return ErrConflict
	}
	r, err := scanCheckpoint(tx.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE id=$1`, f.CheckpointID))
	if err != nil {
		return err
	}
	if r.ResumeCommand == nil || !e.validFor(*r.ResumeCommand) {
		return ErrConflict
	}
	return nil
}
