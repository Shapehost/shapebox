package machines

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"time"
)

func (s *Store) RecoverCheckpointColdContained(ctx context.Context, actor, project, machine, key string, acknowledge, terminate bool) (_ CheckpointColdOperation, _ bool, err error) {
	defer unknownIsUnauthorized(&err)
	var empty CheckpointColdOperation
	if !acknowledge || !terminate || !text(actor, 128) || !text(project, 128) || !commandID.MatchString(machine) || !text(key, 256) {
		return empty, false, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return empty, false, e
	}
	defer tx.Rollback()
	if e = idleLock(ctx, tx, machine); e != nil {
		return empty, false, e
	}
	if e = member(ctx, tx, actor, project, true); e != nil {
		return empty, false, e
	}
	raw, _ := json.Marshal(map[string]any{"machine_id": machine, "acknowledge_target_data_loss": true, "acknowledge_termination": true})
	hash := sha256.Sum256(raw)
	if e = machineInProject(ctx, tx, project, machine); e != nil {
		return empty, false, e
	}
	if _, e = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "checkpoint-cold-recover-contained:"+project+":"+key); e != nil {
		return empty, false, e
	}
	var operation string
	var old []byte
	e = tx.QueryRowContext(ctx, `SELECT id,request_sha256 FROM operations WHERE project_id=$1 AND action='machine.checkpoint.cold-recover-contained' AND idempotency_key=$2`, project, key).Scan(&operation, &old)
	if e == nil {
		if !bytes.Equal(old, hash[:]) {
			return empty, false, ErrConflict
		}
		r, e := scanCold(tx.QueryRowContext(ctx, `SELECT `+coldColumns+` FROM machine_checkpoint_cold_recoveries WHERE contained_recovery_operation_id=$1`, operation))
		if e != nil {
			return empty, false, e
		}
		return confirmedRelease(r, true, tx.Commit())
	}
	if !errors.Is(e, sql.ErrNoRows) {
		return empty, false, e
	}
	var pool, node string
	if e = tx.QueryRowContext(ctx, `SELECT pool FROM project_quotas WHERE project_id=$1 FOR UPDATE`, project).Scan(&pool); e != nil {
		return empty, false, e
	}
	if e = tx.QueryRowContext(ctx, `SELECT node_id FROM machines WHERE id=$1 AND project_id=$2`, machine, project).Scan(&node); errors.Is(e, sql.ErrNoRows) {
		return empty, false, ErrUnauthorized
	} else if e != nil {
		return empty, false, e
	}
	if e = lockAdmissionNode(ctx, tx, node); e != nil {
		return empty, false, e
	}
	m, e := scanMachine(tx.QueryRowContext(ctx, `SELECT `+machineColumns+` FROM machines WHERE id=$1 FOR UPDATE`, machine))
	if e != nil {
		return empty, false, e
	}
	r, e := scanCold(tx.QueryRowContext(ctx, `SELECT `+coldColumns+` FROM machine_checkpoint_cold_recoveries WHERE machine_id=$1 FOR UPDATE`, machine))
	if e != nil {
		return empty, false, ErrConflict
	}
	if m.CurrentOperationID != r.OperationID || m.DesiredState != "running" || m.ObservedState != "pending" || r.Receipt != nil || r.DisposalReceipt != nil || r.ContainedRecoveryCommand != nil || r.LaunchRecoveryCommand != nil || r.SourceCleanupReceipt != nil {
		return empty, false, ErrConflict
	}
	var held bool
	if e = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM machine_reservations WHERE machine_id=$1 AND released_at IS NULL AND compute_released_at IS NULL AND disk_released_at IS NULL)`, machine).Scan(&held); e != nil {
		return empty, false, e
	}
	if !held {
		return empty, false, ErrConflict
	}
	operation, e = id()
	if e != nil {
		return empty, false, e
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return empty, false, e
	}
	command := hostruntime.CheckpointColdContainedRecoveryCommand{Version: 1, OperationID: operation, Cold: *r.Command.CheckpointColdRecovery, IssuedAt: now.UTC(), TargetDataLossAcknowledged: true, TerminationAcknowledged: true}
	if !command.Valid() {
		return empty, false, ErrConflict
	}
	if _, e = tx.ExecContext(ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES($1,$2,'machine.checkpoint.cold-recover-contained',$3,$4,$5)`, operation, project, key, hash[:], string(raw)); e != nil {
		return empty, false, e
	}
	body, _ := json.Marshal(command)
	if _, e = tx.ExecContext(ctx, `UPDATE machine_checkpoint_cold_recoveries SET contained_recovery_operation_id=$2,contained_recovery_command=$3 WHERE operation_id=$1`, r.OperationID, operation, string(body)); e != nil {
		return empty, false, e
	}
	if e = observationEvent(ctx, tx, operation, "operation.requested", 0, body); e != nil {
		return empty, false, e
	}
	r.ContainedRecoveryCommand = &command
	return confirmedRelease(r, false, audit.RecordAndCommit(ctx, tx, operatorEvent(actor, false, "checkpoint.cold_recover", "machine.checkpoint.cold-recover-contained", project, machine, operation)))
}
func (s *Store) AuthorizeCheckpointColdContainedRecovery(ctx context.Context, leaf *x509.Certificate, operation, hash string) (executiongrant.Grant, error) {
	var empty executiongrant.Grant
	if s.signer == nil {
		return empty, ErrNoCapacity
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return empty, e
	}
	defer tx.Rollback()
	r, e := coldNode(ctx, tx, leaf, operation)
	if e != nil {
		return empty, e
	}
	if r.ContainedRecoveryCommand == nil || r.ContainedRecoveryCommand.SHA256() != hash || r.Receipt != nil || r.DisposalReceipt != nil || r.LaunchRecoveryCommand != nil || r.ContainedRecoveryReceipt != nil {
		return empty, ErrConflict
	}
	var current, desired string
	if e = tx.QueryRowContext(ctx, `SELECT current_operation_id,desired_state FROM machines WHERE id=$1`, r.MachineID).Scan(&current, &desired); e != nil {
		return empty, e
	}
	if current != r.OperationID || desired != "running" {
		return empty, ErrConflict
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return empty, e
	}
	now = now.UTC()
	g, e := s.signer.SignCheckpoint(executiongrant.CheckpointColdContainedRecoveryScope, hash, r.NodeID, r.Command.NodeGeneration, r.ContainedRecoveryCommand.OperationID, now, now.Add(30*time.Second))
	if e != nil {
		return empty, e
	}
	return confirmedResult(g, tx.Commit())
}
func (s *Store) CompleteCheckpointColdContainedRecovery(ctx context.Context, leaf *x509.Certificate, input hostruntime.CheckpointColdContainedRecoveryResult) (CheckpointColdOperation, bool, error) {
	var empty CheckpointColdOperation
	if !input.ValidFor(input.Command) {
		return empty, false, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return empty, false, e
	}
	defer tx.Rollback()
	r, e := coldNode(ctx, tx, leaf, input.Command.Cold.Identity.OperationID)
	if e != nil {
		return empty, false, e
	}
	if r.ContainedRecoveryCommand == nil || !input.ValidFor(*r.ContainedRecoveryCommand) || r.Receipt != nil || r.DisposalReceipt != nil || r.LaunchRecoveryReceipt != nil {
		return empty, false, ErrConflict
	}
	if r.ContainedRecoveryReceipt != nil {
		if !sameCheckpointJSON(r.ContainedRecoveryReceipt, input) {
			return empty, false, ErrConflict
		}
		return confirmedRelease(r, true, tx.Commit())
	}
	var current, desired, observed string
	if e = tx.QueryRowContext(ctx, `SELECT current_operation_id,desired_state,observed_state FROM machines WHERE id=$1`, r.MachineID).Scan(&current, &desired, &observed); e != nil {
		return empty, false, e
	}
	if current != r.OperationID || desired != "running" || observed != "pending" {
		return empty, false, ErrConflict
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return empty, false, e
	}
	now = now.UTC()
	if input.CompletedAt.After(now.Add(5 * time.Second)) {
		return empty, false, ErrInvalid
	}
	raw, _ := json.Marshal(input)
	if _, e = tx.ExecContext(ctx, `UPDATE machine_checkpoint_cold_recoveries SET contained_recovery_receipt=$2 WHERE operation_id=$1`, r.OperationID, string(raw)); e != nil {
		return empty, false, e
	}
	result, e := tx.ExecContext(ctx, `UPDATE machine_reservations SET compute_released_at=$2,disk_released_at=$2 WHERE machine_id=$1 AND released_at IS NULL AND disk_released_at IS NULL`, r.MachineID, now)
	if e != nil {
		return empty, false, e
	}
	n, e := result.RowsAffected()
	if e != nil || n != 1 {
		return empty, false, ErrConflict
	}
	if _, e = tx.ExecContext(ctx, `UPDATE machines SET desired_state='suspended',desired_revision=desired_revision+1,observed_state='cold_contained_recovered',observed_at=$2,observed_revision=observed_revision+1 WHERE id=$1`, r.MachineID, now); e != nil {
		return empty, false, e
	}
	for _, op := range []struct{ id, status string }{{r.OperationID, "canceled"}, {r.ContainedRecoveryCommand.OperationID, "succeeded"}} {
		var rev int64
		if e = tx.QueryRowContext(ctx, `UPDATE operations SET status=$2,revision=revision+1,observed_state=$3 WHERE id=$1 RETURNING revision`, op.id, op.status, string(raw)).Scan(&rev); e != nil {
			return empty, false, e
		}
		if e = observationEvent(ctx, tx, op.id, "operation.transitioned", rev, raw); e != nil {
			return empty, false, e
		}
	}
	if r.DisposalCommand != nil {
		var rev int64
		if e = tx.QueryRowContext(ctx, `UPDATE operations SET status='canceled',revision=revision+1,observed_state=$2 WHERE id=$1 RETURNING revision`, r.DisposalCommand.OperationID, string(raw)).Scan(&rev); e != nil {
			return empty, false, e
		}
		if e = observationEvent(ctx, tx, r.DisposalCommand.OperationID, "operation.transitioned", rev, raw); e != nil {
			return empty, false, e
		}
	}
	if r.LaunchRecoveryCommand != nil {
		var rev int64
		if e = tx.QueryRowContext(ctx, `UPDATE operations SET status='failed',revision=revision+1,observed_state=$2 WHERE id=$1 RETURNING revision`, r.LaunchRecoveryCommand.OperationID, string(raw)).Scan(&rev); e != nil {
			return empty, false, e
		}
		if e = observationEvent(ctx, tx, r.LaunchRecoveryCommand.OperationID, "operation.transitioned", rev, raw); e != nil {
			return empty, false, e
		}
	}
	r.ContainedRecoveryReceipt = &input
	return confirmedRelease(r, false, tx.Commit())
}
