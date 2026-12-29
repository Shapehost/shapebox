package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"errors"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// cleanupDamageTarget resolves a pending delete of an unclaimed suspension.
// The existing cleanup grant also covers receipt replay and other lineages.
// This narrower read never signs a grant or authorizes cleanup.
func (s *Store) cleanupDamageTarget(ctx context.Context, leaf *x509.Certificate, id, hash string) (hostruntime.CleanupDamageTarget, error) {
	var zero hostruntime.CleanupDamageTarget
	if !commandID.MatchString(id) || !commandHash.MatchString(hash) {
		return zero, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return zero, err
	}
	defer tx.Rollback()
	target, err := lockedCleanupDamageTarget(ctx, tx, leaf, id, hash)
	if err != nil {
		return zero, err
	}
	return confirmedResult(target, tx.Commit())
}

func lockedCleanupDamageTarget(ctx context.Context, tx *sql.Tx, leaf *x509.Certificate, id, hash string) (hostruntime.CleanupDamageTarget, error) {
	var zero hostruntime.CleanupDamageTarget
	r, err := checkpointNode(ctx, tx, leaf, id)
	if err != nil {
		return zero, err
	}
	target, err := retainedCleanupDamageTarget(r)
	if err != nil || r.ID != id || target.Cleanup.SHA256() != hash {
		return zero, ErrConflict
	}
	src := target.Suspended.Manifest.Source

	// Bind the stored operation IDs independently of the embedded JSON and
	// refuse even a prior resume attempt with no current command or receipt.
	var pending string
	err = tx.QueryRowContext(ctx, `SELECT o.id FROM machine_checkpoints c
 JOIN operations o ON o.id=c.cleanup_operation_id AND o.project_id=c.project_id
 JOIN outbox_events e ON e.operation_id=o.id AND e.event_type='operation.requested' AND e.operation_revision=0
 JOIN nodes n ON n.id=c.node_id
 WHERE c.id=$1 AND c.source_operation_id=$2 AND c.suspend_operation_id=$3 AND o.id=$4
 AND o.action='machine.checkpoint.delete' AND o.status='pending' AND o.desired_state->>'machine_id'=c.machine_id
 AND e.payload=c.cleanup_command AND n.reported_generation=$5 AND c.resume_operation_id IS NULL
 AND NOT EXISTS(SELECT FROM checkpoint_resume_attempts a WHERE a.checkpoint_id=c.id)
 AND NOT EXISTS(SELECT FROM checkpoint_damage_fences f WHERE f.checkpoint_id=c.id)
 FOR UPDATE OF o`, id, src.StartOperationID, src.SuspendOperationID, target.Cleanup.OperationID, src.NodeGenerationSHA256).Scan(&pending)
	if errors.Is(err, sql.ErrNoRows) {
		return zero, ErrConflict
	}
	if err != nil {
		return zero, err
	}
	m, err := scanMachine(tx.QueryRowContext(ctx, `SELECT `+machineColumns+` FROM machines WHERE id=$1`, r.MachineID))
	if err != nil {
		return zero, err
	}
	if m.ProjectID != r.ProjectID || m.NodeID != r.NodeID || m.DesiredState != "deleted" || m.ObservedState != "suspended" ||
		m.CurrentOperationID != src.StartOperationID || m.AssignmentID != src.AssignmentID || m.AssignmentEpoch != src.AssignmentEpoch ||
		m.Generation != src.Generation || m.NodeGenerationSHA256 != src.NodeGenerationSHA256 {
		return zero, ErrConflict
	}
	source, err := loadCommand(ctx, tx, r.NodeID, src.StartOperationID)
	if err != nil {
		return zero, err
	}
	owner := source.DiskOwnerOperationID
	if owner == "" {
		owner = source.OperationID
	}
	if owner != src.DiskOwnerOperationID || source.SHA256() != src.StartCommandSHA256 || !damageResumeAssigned(m, &source) {
		return zero, ErrConflict
	}
	if err = lockSuspendedReservations(ctx, tx, r, source); err != nil {
		return zero, err
	}
	return target, nil
}

// Reporting and authenticated replay must agree on the retained suspension.
// Live authorization also requires the locked operation and reservation checks.
func retainedCleanupDamageTarget(r CheckpointOperation) (hostruntime.CleanupDamageTarget, error) {
	var zero hostruntime.CleanupDamageTarget
	if r.State != "cleaning" || r.CleanupCommand == nil || r.CleanupReceipt != nil ||
		r.SuspendCommand == nil || r.SuspendReceipt == nil || !r.SuspendReceipt.ValidFor(*r.SuspendCommand) ||
		r.Discovery.CheckpointID != r.ID || r.SuspendCommand.CheckpointID != r.ID || r.Discovery.Source != r.SuspendCommand.Source ||
		r.ResumeCommand != nil || r.ResumeReceipt != nil || r.AbortCommand != nil || r.AbortReceipt != nil ||
		r.CollectCommand != nil || r.CollectReceipt != nil || r.SuspendAbortCommand != nil || r.SuspendAbortReceipt != nil {
		return zero, ErrConflict
	}
	target := hostruntime.CleanupDamageTarget{Cleanup: *r.CleanupCommand, Suspended: *r.SuspendReceipt}
	src := target.Suspended.Manifest.Source
	if !target.Valid() || src.MachineID != r.MachineID || src.NodeID != r.NodeID || src.ProjectID != r.ProjectID {
		return zero, ErrConflict
	}
	return target, nil
}
