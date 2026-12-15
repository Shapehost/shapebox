package machines

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// teardownCheckpointDeletion verifies a linear chain of warm resumes from
// initial creation through a typed stop and checkpoint deletion. It cannot
// authorize a reboot collection or stand in for local exit evidence.
func (evidence *teardownInventoryEvidence) teardownCheckpointDeletion(ctx context.Context, tx *sql.Tx, owner hostruntime.RecoveryOwnerClaim, node, generation string, captures []teardownSnapshotEvidence) error {
	r, err := checkpointDeletedRead(ctx, tx, owner.MachineID, generation, false)
	if err != nil {
		return err
	}
	c := r.command
	if !r.decoded || !r.result.ValidFor(c) || c.Abort != nil || c.MachineID != owner.MachineID ||
		len(r.checkpoints) == 0 || len(r.checkpoints) > 1023 || len(r.holds) != len(r.checkpoints) {
		return ErrConflict
	}
	if err := teardownCheckpointOperations(ctx, tx, owner, node, c.OperationID, len(r.checkpoints), len(captures)); err != nil {
		return err
	}
	start, err := loadCommand(ctx, tx, node, owner.OwnerOperationID)
	if err != nil {
		return err
	}
	if start.Version != 1 || start.Generation != 1 || start.MachineID != owner.MachineID || start.NodeGeneration != generation {
		return ErrConflict
	}
	byStart := make(map[string]CheckpointOperation)
	for _, row := range r.checkpoints {
		if row.ProjectID != owner.ProjectID || row.NodeID != node || row.MachineID != owner.MachineID ||
			row.SuspendCommand == nil || row.SuspendReceipt == nil || row.ResumeCommand == nil || row.ResumeReceipt == nil ||
			row.SuspendCommand.ColdOrigin != nil || row.RetryOwnership != nil || row.ResumeRetirementCommand != nil ||
			row.AbortCommand != nil || row.RefusalProbe != nil || row.RecoveryProbe != nil ||
			(row.CollectCommand == nil) != (row.CollectReceipt == nil) {
			return ErrConflict
		}
		s := row.SuspendCommand
		if _, ok := byStart[s.Source.StartOperationID]; ok {
			return ErrConflict
		}
		byStart[s.Source.StartOperationID] = row
	}
	var head hostruntime.ResumeResult
	for i := 0; i < len(r.checkpoints); i++ {
		row, ok := byStart[start.OperationID]
		if !ok {
			return ErrConflict
		}
		s, rs := row.SuspendCommand, row.ResumeCommand
		src := s.Source
		if s.CheckpointID != row.ID || !row.SuspendReceipt.ValidFor(*s) || src.ProjectID != owner.ProjectID ||
			src.MachineID != owner.MachineID || src.DiskOwnerOperationID != owner.OwnerOperationID || src.NodeID != node ||
			src.NodeGenerationSHA256 != generation || src.ProfileSHA256 != c.ProfileSHA256 ||
			src.Generation != start.Generation || src.AssignmentID != start.AssignmentID ||
			src.StartCommandSHA256 != start.SHA256() {
			return ErrConflict
		}
		if rs.Version != 5 || !rs.Valid() || rs.CheckpointResume == nil || rs.CheckpointResume.Version != 1 ||
			!row.ResumeReceipt.ValidFor(*rs.CheckpointResume) ||
			rs.CheckpointResume.ManifestSHA256 != row.SuspendReceipt.Manifest.SHA256() ||
			rs.PreviousOperationID != start.OperationID || rs.PreviousCommandSHA256 != start.SHA256() ||
			rs.MachineID != owner.MachineID || rs.DiskOwnerOperationID != owner.OwnerOperationID ||
			rs.NodeGeneration != generation || rs.NodeID != node || rs.Generation != start.Generation+1 {
			return ErrConflict
		}
		if prior := row.CollectCommand; prior != nil {
			next := byStart[rs.OperationID]
			if prior.Version != 1 || next.SuspendReceipt == nil || !sameCheckpointJSON(prior.Target, *row.SuspendReceipt) ||
				!sameCheckpointJSON(prior.Resume, *row.ResumeReceipt) ||
				!sameCheckpointJSON(prior.Successor, *next.SuspendReceipt) {
				return ErrConflict
			}
		}
		if i > 0 && (s.IssuedAt.Before(head.CompletedAt) || !sameCheckpointJSON(row.SuspendReceipt.SourceExit.Runtime, head.Runtime)) {
			return ErrConflict
		}
		next, err := loadCommand(ctx, tx, node, rs.OperationID)
		if err != nil {
			return err
		}
		if !sameCheckpointJSON(next, *rs) {
			return ErrConflict
		}
		head = *row.ResumeReceipt
		start = next
	}
	if c.StartOperationID != start.OperationID || c.StartCommandSHA256 != start.SHA256() ||
		r.anchor.ResumeCommand == nil || r.anchor.ResumeCommand.OperationID != start.OperationID {
		return ErrConflict
	}
	var terminal hostruntime.PersistentStatus
	if err = teardownResumeStop(ctx, tx, owner, head, r.result, &terminal); err != nil {
		return err
	}
	_, err = checkpointDeletedBinding(r, owner.OwnerOperationID, owner.ProjectID, node, generation, c.ProfileSHA256, start.OperationID)
	if err != nil {
		return err
	}
	if len(captures) > 0 {
		if err = teardownWarmCaptures(ctx, tx, owner, start, terminal, r.result, captures); err != nil {
			return err
		}
	}
	return evidence.record(owner, generation, terminal, r.result)
}

// teardownSnapshotHistory already verified each source command, clean stop,
// disk sizes and deleted pair. Only the terminal resume can supply that stop.
// The database timestamps bound admission. Compare the node's timestamps
// separately, since the two clocks can differ.
func teardownWarmCaptures(ctx context.Context, tx *sql.Tx, owner hostruntime.RecoveryOwnerClaim, head Command, terminal hostruntime.PersistentStatus, cleanup hostruntime.CheckpointCleanupResult, captures []teardownSnapshotEvidence) error {
	request := sha256.Sum256(stopRequestBytes(owner.MachineID))
	var raw []byte
	var completed time.Time
	// Stop inserts the operation before the request. ObserveRuntime reads
	// the database clock after locking the machine. Cleanup releases the
	// machine reservation only after its deletion operation is admitted.
	err := tx.QueryRowContext(ctx, `
 SELECT s.completion,s.completed_at FROM machine_stops s
 JOIN operations o ON o.id=s.operation_id AND o.project_id=$1 AND o.action='machine.stop'
   AND o.desired_state=jsonb_build_object('machine_id',s.machine_id) AND o.request_sha256=$4
   AND o.created_at<=s.requested_at
 JOIN machines m ON m.id=s.machine_id AND m.node_id=s.node_id
 JOIN machine_runtime_observations v ON v.machine_id=m.id AND v.operation_id=s.create_operation_id
   AND v.node_id=m.node_id AND v.applied_revision=m.observed_revision-1 AND s.requested_at<=v.received_at
 JOIN machine_reservations h ON h.machine_id=m.id AND h.node_id=m.node_id
 JOIN operations cleanup ON cleanup.id=$5 AND cleanup.created_at<=h.released_at
 WHERE s.machine_id=$2 AND s.create_operation_id=$3 AND s.completed_at IS NOT NULL
 AND NOT EXISTS(SELECT FROM operations other WHERE other.project_id=$1 AND other.action='machine.stop'
   AND other.desired_state->>'machine_id'=$2 AND other.id<>s.operation_id)`,
		owner.ProjectID, owner.MachineID, head.OperationID, request[:], cleanup.Command.OperationID).Scan(&raw, &completed)
	if err == sql.ErrNoRows {
		return ErrConflict
	}
	if err != nil {
		return err
	}
	proof := terminal.Shutdown
	want := StopCompletion{ComputeReleased: true, MachineID: owner.MachineID, OperationID: proof.StopOperationID, CreateOperationID: head.OperationID,
		NodeID: head.NodeID, CommandSHA256: head.SHA256(), ObservedState: "stopped", ReservationsHeld: true, CompletedAt: completed.UTC()}
	var done StopCompletion
	if len(raw) > 65536 || decodeStrictJSON(raw, &done) != nil || done != want {
		return ErrConflict
	}
	disks := head.CheckpointResume.Manifest.Artifacts
	for _, snap := range captures {
		c := snap.Capture
		if c.ProjectID != owner.ProjectID || c.SourceMachineID != owner.MachineID || c.DiskOwnerOperationID != owner.OwnerOperationID ||
			!sameCheckpointJSON(snap.Source, head) || c.StopOperationID != proof.StopOperationID ||
			c.ShutdownEvidenceSHA256 != hostruntime.ShutdownEvidenceSHA256(*proof) ||
			snap.Manifest.Root.Bytes != disks.Root.Bytes || snap.Manifest.Data.Bytes != disks.Data.Bytes ||
			c.IssuedAt.Before(completed) || snap.Manifest.CreatedAt.Before(*terminal.StoppedAt) || snap.Manifest.CreatedAt.After(cleanup.Deleted.DeletedAt) {
			return ErrConflict
		}
	}
	return nil
}

func teardownResumeStop(ctx context.Context, tx *sql.Tx, owner hostruntime.RecoveryOwnerClaim, head hostruntime.ResumeResult, cleanup hostruntime.CheckpointCleanupResult, terminal *hostruntime.PersistentStatus) error {
	// Even without a snapshot, the resumed shutdown must follow the exact
	// machine.stop admission. Compare only database times for this ordering.
	stopRequest := sha256.Sum256(stopRequestBytes(owner.MachineID))
	var raw, digest, observation, requestHash []byte
	var stop, key string
	var receipt []byte
	var received sql.NullTime
	err := tx.QueryRowContext(ctx, `SELECT s.operation_id,s.runtime_receipt,s.receipt_sha256,v.report,v.request_sha256,v.report_key,v.receipt,v.received_at
 FROM machine_stops s JOIN operations o ON o.id=s.operation_id AND o.project_id=$1 AND o.action='machine.stop'
 AND o.desired_state=jsonb_build_object('machine_id',s.machine_id) AND o.request_sha256=$5
 AND o.created_at<=s.requested_at AND o.status='succeeded' AND o.observed_state=s.runtime_receipt
 JOIN machines m ON m.id=s.machine_id AND m.node_id=s.node_id
 JOIN machine_runtime_observations v ON v.machine_id=m.id AND v.operation_id=s.create_operation_id
 AND v.node_id=m.node_id AND v.applied_revision=m.observed_revision-1
 AND s.requested_at<=v.received_at AND v.received_at<=s.completed_at
 WHERE s.machine_id=$2 AND s.create_operation_id=$3 AND s.command_sha256=$4 AND s.completed_at IS NOT NULL`,
		owner.ProjectID, owner.MachineID, head.Status.OperationID, head.Status.CommandSHA256, stopRequest[:]).Scan(&stop, &raw, &digest, &observation, &requestHash, &key, &receipt, &received)
	if err == sql.ErrNoRows {
		return ErrConflict
	}
	if err != nil {
		return err
	}
	var sr StopResult
	if !teardownHashedJSON(raw, digest, &sr) || sr.StopOperationID != stop || sr.CommandSHA256 != head.Status.CommandSHA256 {
		return ErrConflict
	}
	var last RuntimeObservation
	if !teardownHashedJSON(observation, requestHash, &last) || last.ReportKey != key || last.ObservedAt.IsZero() ||
		!teardownAppliedReceipt(receipt, received, owner.MachineID, cleanup.Command.NodeID, last) ||
		last.OperationID != head.Status.OperationID ||
		last.CommandSHA256 != head.Status.CommandSHA256 || !sameCheckpointJSON(last.Status, sr.Status) {
		return ErrConflict
	}
	status := sr.Status
	if !status.ValidObservation() || status.State != "stopped" || status.Shutdown == nil ||
		status.Shutdown.StopOperationID != stop || status.StoppedAt == nil ||
		status.StoppedAt.Before(head.CompletedAt) || cleanup.Deleted.DeletedAt.Before(*status.StoppedAt) {
		return ErrConflict
	}
	// Match hostruntime.checkpointStoppedMatches. All startup evidence must
	// survive the transition from the resumed runtime to its stopped file.
	running := status
	running.State = "running"
	running.StoppedAt = nil
	running.Shutdown = nil
	running.Evidence.CleanupVerified = false
	if !sameCheckpointJSON(running, head.Status) {
		return ErrConflict
	}
	*terminal = status
	return nil
}

// Cross-check the independently stored operation, assignment and attempt
// records. No attempt may be omitted by selecting only a successful head.
func teardownCheckpointOperations(ctx context.Context, tx *sql.Tx, owner hostruntime.RecoveryOwnerClaim, node, deletion string, count, captures int) error {
	// DeleteCheckpointMachine hashes the same machine_id body as Stop.
	// Capture completion holds a shared lock on the stopped machine. The
	// exclusive cleanup admission changes its desired state to deleted.
	// The separate snapshot delete can happen on either side of cleanup.
	request := sha256.Sum256(stopRequestBytes(owner.MachineID))
	var ok bool
	err := tx.QueryRowContext(ctx, `
 SELECT (SELECT count(*) FROM checkpoint_resume_attempts WHERE machine_id=$1)=$5
 AND (SELECT count(*) FROM machine_incarnations WHERE machine_id=$1)=$5+1
 AND (SELECT count(*) FROM machine_stops WHERE machine_id=$1)=1
 AND NOT EXISTS(SELECT FROM machine_reboot_collections WHERE machine_id=$1)
 AND (SELECT count(*) FROM disk_snapshots WHERE source_machine_id=$1)=$6
 AND NOT EXISTS(SELECT FROM snapshot_restore_references WHERE machine_id=$1)
 AND NOT EXISTS(SELECT FROM publication_restore_references WHERE machine_id=$1)
 AND NOT EXISTS(
  SELECT FROM machine_incarnations i
  LEFT JOIN machine_command_receipts a ON a.operation_id=i.operation_id AND a.node_id=$2
     AND a.machine_id=$1 AND a.assignment_id=i.assignment_id
  LEFT JOIN operations o ON o.id=i.operation_id AND o.project_id=$3 AND o.status='succeeded'
  WHERE i.machine_id=$1 AND (o.id IS NULL OR a.operation_id IS NULL OR i.node_id<>$2
     OR i.transition_canceled_at IS NOT NULL OR (i.generation=1 AND o.action<>'machine.create')))
 AND EXISTS(SELECT FROM operations o JOIN machine_checkpoints c ON c.cleanup_operation_id=o.id
  WHERE o.id=$4 AND c.machine_id=$1 AND o.project_id=$3 AND o.status='succeeded'
    AND o.action='machine.checkpoint.delete' AND o.desired_state=jsonb_build_object('machine_id',$1::text)
    AND o.observed_state=c.cleanup_receipt AND o.request_sha256=$7
    AND NOT EXISTS(SELECT FROM disk_snapshots d WHERE d.source_machine_id=$1
      AND (d.ready_at IS NULL OR d.ready_at>o.created_at)))
 AND (SELECT count(*) FROM machine_checkpoints c
  JOIN machine_command_receipts source ON source.operation_id=c.source_operation_id
    AND source.command_sha256=c.suspend_command->'source'->>'start_command_sha256'
  JOIN machine_command_receipts resumed ON resumed.operation_id=c.resume_operation_id
    AND resumed.command_sha256=c.resume_receipt->'status'->>'command_sha256'
  JOIN operations s ON s.id=c.suspend_operation_id AND s.project_id=$3 AND s.action='machine.suspend'
    AND s.status='succeeded' AND s.desired_state->>'machine_id'=$1 AND s.observed_state=c.suspend_receipt
  JOIN operations r ON r.id=c.resume_operation_id AND r.project_id=$3 AND r.action='machine.resume'
    AND r.status='succeeded' AND r.desired_state->>'machine_id'=$1 AND r.observed_state=c.resume_receipt
  JOIN checkpoint_resume_attempts a ON a.operation_id=r.id AND a.machine_id=$1 AND a.project_id=$3
    AND a.node_id=$2 AND a.checkpoint_id=c.id AND a.additional_disk_mib=0 AND a.command=c.resume_command AND a.resume_receipt=c.resume_receipt
  LEFT JOIN operations h ON h.id=c.collect_operation_id AND h.project_id=$3 AND h.action='machine.checkpoint.collect'
    AND h.status='succeeded' AND h.observed_state=c.collect_receipt
  WHERE c.machine_id=$1 AND c.source_operation_id=c.suspend_command->'source'->>'start_operation_id'
    AND s.id=c.suspend_command->'source'->>'suspend_operation_id' AND r.id=c.resume_command->>'operation_id'
    AND ((c.collect_operation_id IS NULL AND c.collect_receipt IS NULL) OR h.id IS NOT NULL))=$5`,
		owner.MachineID, node, owner.ProjectID, deletion, count, captures, request[:]).Scan(&ok)
	if err != nil {
		return err
	}
	if !ok {
		return ErrConflict
	}
	return nil
}
