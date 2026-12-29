package machines

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// The private v8 preimage cannot be dispatched as an ordinary Command.
// Only consume this projection while the caller still owns the transaction.
type damageStartupLineage struct {
	source               Machine
	successor            damageRecoveryEnvelope
	result               hostruntime.CheckpointDamageRecoveryResult
	authorized, recorded time.Time
}

func lockDamageStartupLineage(ctx context.Context, tx *sql.Tx, project, op string) (damageStartupLineage, error) {
	var zero damageStartupLineage
	if !commandID.MatchString(op) {
		return zero, ErrInvalid
	}
	var node, machine string
	err := tx.QueryRowContext(ctx, `SELECT node_id,machine_id FROM checkpoint_damage_fences
 WHERE recovery_operation_id=$1 AND project_id=$2 AND recovery_result IS NOT NULL`, op, project).Scan(&node, &machine)
	if errors.Is(err, sql.ErrNoRows) {
		return zero, ErrConflict
	}
	if err != nil {
		return zero, err
	}
	if err = lockAdmissionNode(ctx, tx, node); err != nil {
		return zero, err
	}
	m, err := scanMachine(tx.QueryRowContext(ctx, `SELECT `+machineColumns+` FROM machines WHERE id=$1 AND project_id=$2 FOR UPDATE`, machine, project))
	if err != nil {
		return zero, err
	}
	if m.NodeID != node || m.DesiredState != "suspended" || m.ObservedState != "checkpoint_damaged" {
		return zero, ErrConflict
	}
	if err = rebootUnfenced(ctx, tx, machine); err != nil {
		return zero, err
	}
	var raw, receipt []byte
	var digest string
	var disk int64
	var v damageStartupLineage
	f, err := scanCheckpointDamageFence(tx.QueryRowContext(ctx, `SELECT `+checkpointDamageFenceColumns+`,recovery_command,recovery_sha256,recovery_source_disk_mib,recovery_result,recovery_authorized_at,recovery_recorded_at
 FROM checkpoint_damage_fences WHERE machine_id=$1 AND project_id=$2 AND node_id=$3 AND recovery_operation_id=$4 AND recovery_result IS NOT NULL FOR UPDATE`, machine, project, node, op), &raw, &digest, &disk, &receipt, &v.authorized, &v.recorded)
	if err != nil {
		return zero, err
	}
	if f.Result == nil || f.Deletion != "" || !f.Notice.DiskDataPreserved || f.recoveryOperation != op ||
		decodeStrictJSON(raw, &v.successor) != nil || decodeStrictJSON(receipt, &v.result) != nil {
		return zero, ErrConflict
	}
	cp, err := scanCheckpoint(tx.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE id=$1 FOR UPDATE`, f.CheckpointID))
	if err != nil {
		return zero, err
	}
	if err = checkpointDamageFenceBound(ctx, tx, cp, f); err != nil {
		return zero, err
	}
	if cp.State != "damage_fenced" || !damageResumeAssigned(m, cp.ResumeCommand) || cp.ResumeReceipt != nil ||
		cp.AbortCommand != nil || cp.AbortReceipt != nil || cp.RefusalObservation != nil || cp.CleanupCommand != nil || cp.CleanupReceipt != nil ||
		cp.SuspendCommand == nil || cp.SuspendReceipt == nil || !cp.SuspendReceipt.ValidFor(*cp.SuspendCommand) ||
		!checkpoint.DamageSourceExitMatches(f.Result.Diagnosis, cp.SuspendReceipt.Manifest, cp.SuspendReceipt.SourceExit) {
		return zero, ErrConflict
	}
	e := v.successor
	c := e.Recovery
	if !e.validFor(*cp.ResumeCommand) || c.SHA256() != digest || e.Machine.OperationID != op || e.Machine.NodeID != node ||
		e.Machine.MachineID != machine || e.Machine.ReservedDiskMiB != disk || c.Candidate.FenceSHA256 != f.Result.SHA256() ||
		!v.result.ValidFor(c) || v.authorized.Before(c.Candidate.IssuedAt) || v.result.Status.StartedAt.Before(v.authorized) || v.recorded.Before(v.result.CompletedAt) {
		return zero, ErrConflict
	}
	if err = checkpointColdSameBoot(ctx, tx, node, v.result.CurrentCompatibility); err != nil {
		return zero, err
	}
	if err = lockCheckpointReservations(ctx, tx, cp, *cp.ResumeCommand, true); err != nil {
		return zero, err
	}
	request := damageRecoveryRequest{MachineID: machine, FenceOperationID: f.OperationID, Source: c.Candidate.Source, AcknowledgeProcessLoss: true}
	body, err := json.Marshal(request)
	if err != nil {
		return zero, err
	}
	expected := sha256.Sum256(body)
	var stored []byte
	err = tx.QueryRowContext(ctx, `SELECT request_sha256 FROM operations WHERE id=$1 AND project_id=$2 AND action='machine.checkpoint.damage-recover'
 AND status='pending' AND desired_state=$3::jsonb FOR UPDATE`, op, project, string(body)).Scan(&stored)
	if errors.Is(err, sql.ErrNoRows) {
		return zero, ErrConflict
	}
	if err != nil {
		return zero, err
	}
	var generation string
	var competing bool
	err = tx.QueryRowContext(ctx, `SELECT reported_generation,
 EXISTS(SELECT 1 FROM machine_checkpoint_cold_recoveries WHERE machine_id=$2)
 OR EXISTS(SELECT 1 FROM machine_incarnations WHERE operation_id=$3)
 OR EXISTS(SELECT 1 FROM machine_command_receipts WHERE operation_id=$3)
 FROM nodes WHERE id=$1`, node, machine, op).Scan(&generation, &competing)
	if err != nil {
		return zero, err
	}
	if competing || generation != m.NodeGenerationSHA256 || !bytes.Equal(stored, expected[:]) {
		return zero, ErrConflict
	}
	v.source = m
	return v, nil
}
