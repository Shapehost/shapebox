package machines

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// checkpointDamageCandidate checks evidence inside a caller-owned transaction.
// Lock in cold admission order, then read the current fence and capture.
// This neither grants admission on a cordoned node nor reserves compute.
// A future admission must repeat policy and capacity checks in its transaction.
func checkpointDamageCandidate(ctx context.Context, tx *sql.Tx, project, machine, fenceHash, source string, acknowledged bool) (hostruntime.CheckpointDamageCandidate, error) {
	var zero hostruntime.CheckpointDamageCandidate
	if !acknowledged || fenceHash == "" || source == "" {
		return zero, ErrInvalid
	}
	var node string
	var locked int
	if err := tx.QueryRowContext(ctx, `SELECT 1 FROM project_quotas WHERE project_id=$1 FOR UPDATE`, project).Scan(&locked); err != nil {
		return zero, err
	}
	if err := tx.QueryRowContext(ctx, `SELECT node_id FROM machines WHERE id=$1 AND project_id=$2`, machine, project).Scan(&node); err != nil {
		return zero, err
	}
	if err := lockAdmissionNode(ctx, tx, node); err != nil {
		return zero, err
	}
	var maintenance, drain bool
	if err := tx.QueryRowContext(ctx, `SELECT maintenance,drain_only FROM node_capacities WHERE node_id=$1 FOR UPDATE`, node).Scan(&maintenance, &drain); err != nil {
		return zero, err
	}
	m, err := scanMachine(tx.QueryRowContext(ctx, `SELECT `+machineColumns+` FROM machines WHERE id=$1 AND project_id=$2 FOR UPDATE`, machine, project))
	if err != nil {
		return zero, err
	}
	if m.NodeID != node || m.DesiredState != "suspended" || m.ObservedState != "checkpoint_damaged" || m.Generation >= 1024 {
		return zero, ErrConflict
	}
	f, err := scanCheckpointDamageFence(tx.QueryRowContext(ctx, `SELECT `+checkpointDamageFenceColumns+` FROM checkpoint_damage_fences WHERE machine_id=$1 AND resume_operation_id=$2 FOR UPDATE`, m.ID, m.CurrentOperationID))
	if errors.Is(err, sql.ErrNoRows) {
		return zero, ErrConflict
	}
	if err != nil {
		return zero, err
	}
	if f.Result == nil || f.Result.SHA256() != fenceHash || f.Deletion != "" || !f.Notice.DiskDataPreserved {
		return zero, ErrConflict
	}
	r, err := scanCheckpoint(tx.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE id=$1 FOR UPDATE`, f.CheckpointID))
	if err != nil {
		return zero, err
	}
	if err = checkpointDamageFenceBound(ctx, tx, r, f); err != nil {
		return zero, err
	}
	if r.State != "damage_fenced" || r.MachineID != m.ID || r.ProjectID != m.ProjectID || r.NodeID != m.NodeID || !damageResumeAssigned(m, r.ResumeCommand) ||
		r.ResumeReceipt != nil || r.AbortCommand != nil || r.AbortReceipt != nil || r.RefusalObservation != nil || r.CleanupCommand != nil || r.CleanupReceipt != nil ||
		r.SuspendCommand == nil || r.SuspendReceipt == nil || !r.SuspendReceipt.ValidFor(*r.SuspendCommand) ||
		!checkpoint.DamageSourceExitMatches(f.Result.Diagnosis, r.SuspendReceipt.Manifest, r.SuspendReceipt.SourceExit) {
		return zero, ErrConflict
	}
	var generation string
	if err = tx.QueryRowContext(ctx, `SELECT reported_generation FROM nodes WHERE id=$1`, m.NodeID).Scan(&generation); err != nil {
		return zero, err
	}
	if generation != m.NodeGenerationSHA256 {
		return zero, ErrConflict
	}
	if err = checkpointColdSameBoot(ctx, tx, m.NodeID, r.SuspendReceipt.Manifest.Compatibility); err != nil {
		return zero, err
	}
	if err = lockSuspendedReservations(ctx, tx, r, *r.ResumeCommand); err != nil {
		return zero, err
	}
	op, err := id()
	if err != nil {
		return zero, err
	}
	assignment, err := id()
	if err != nil {
		return zero, err
	}
	var now time.Time
	if err = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return zero, err
	}
	candidate := hostruntime.CheckpointDamageCandidate{
		Version: 1, Fence: *f.Result, FenceSHA256: fenceHash, Source: source, IssuedAt: now.UTC(),
		ProcessLossAcknowledged: acknowledged, DiskConsistency: hostruntime.CheckpointColdDiskConsistency,
		Identity: checkpoint.ResumeIdentity{OperationID: op, AssignmentID: assignment, AssignmentEpoch: 1, MachineGeneration: m.Generation + 1, NodeGenerationSHA256: generation},
	}
	if !candidate.Valid() {
		return zero, ErrConflict
	}
	if maintenance {
		if drain || source != checkpoint.DamageSourceOwnerDisks {
			return zero, ErrNoCapacity
		}
		if err = checkpointIncidentCordonCurrent(ctx, tx, f); err != nil {
			return zero, err
		}
	}
	return candidate, nil
}

// The caller holds the node, capacity and completed fence locks. Never
// inherit an unrelated cordon, even for the same requester and node.
func checkpointIncidentCordonCurrent(ctx context.Context, tx *sql.Tx, f CheckpointDamageFenceOperation) error {
	var current bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS (
 SELECT 1 FROM checkpoint_damage_fences f
 JOIN node_maintenance_transitions t ON t.node_id=f.node_id AND t.sequence=f.incident_sequence
 WHERE f.operation_id=$1 AND f.node_id=$2 AND f.checkpoint_id=$3 AND f.receipt IS NOT NULL
 AND f.deletion_operation_id IS NULL AND f.class IN ($4,$5)
 AND t.from_mode='active' AND t.to_mode='cordoned' AND t.source=$6 AND t.actor_id=f.requested_by
 AND NOT EXISTS (SELECT 1 FROM node_maintenance_transitions newer WHERE newer.node_id=t.node_id AND newer.sequence>t.sequence)
)`, f.OperationID, f.NodeID, f.CheckpointID, checkpoint.DamageD4, checkpoint.DamageD7, maintenanceSourceCheckpointDamage).Scan(&current)
	if err != nil {
		return err
	}
	if !current {
		return ErrNoCapacity
	}
	return nil
}
