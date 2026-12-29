package machines

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// A successful recovery has exactly one terminal report. Its report key
// is the pending stop ID, and the node reports the helper's exact time.
func damageStopReport(r RuntimeObservation, stop string) bool {
	v := r.Status
	return v.State == "stopped" && v.Shutdown != nil && v.Shutdown.StopOperationID == stop &&
		r.ReportKey == stop && r.OperationID == v.OperationID && r.CommandSHA256 == v.CommandSHA256 &&
		v.StoppedAt != nil && r.ObservedAt.Equal(*v.StoppedAt) &&
		r.ObservedAt.Format(time.RFC3339Nano) == v.StoppedAt.Format(time.RFC3339Nano)
}

// Verify the stopped successor before compute release or renewed authority.
// Use only the locked current assignment and the verified startup binding.
// This proves retained ownership, never eligibility for disposal.
func verifyDamageStop(ctx context.Context, tx *sql.Tx, m Machine, b runtimeBinding, stop string) error {
	c := b.machine
	if b.startup == nil || !damageResumeAssigned(m, &c) || m.DesiredState != "stopped" || m.ObservedState != "stopped" || m.RuntimeStoppedAt == nil || m.NodeID != c.NodeID || m.ID != c.MachineID {
		return ErrConflict
	}
	// Source and successor disk charges do not cover the checkpoint copies.
	recovery := b.startup.Command
	id := recovery.Candidate.Fence.Command.Resume().Manifest.CheckpointID
	cp, err := scanCheckpoint(tx.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE id=$1 FOR UPDATE`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return ErrConflict
	}
	if err != nil {
		return err
	}
	// Rebind the live fence to the accepted startup before using its
	// retained disk charge. The startup alone is historical evidence.
	fence, err := scanCheckpointDamageFence(tx.QueryRowContext(ctx, `SELECT `+checkpointDamageFenceColumns+` FROM checkpoint_damage_fences WHERE checkpoint_id=$1 AND recovery_operation_id=$2`, id, c.OperationID))
	if errors.Is(err, sql.ErrNoRows) {
		return ErrConflict
	}
	if err != nil {
		return err
	}
	if fence.Result == nil || fence.Deletion != "" || !fence.Notice.DiskDataPreserved || fence.Result.SHA256() != recovery.Candidate.FenceSHA256 {
		return ErrConflict
	}
	if err = checkpointDamageFenceBound(ctx, tx, cp, fence); err != nil {
		return err
	}
	envelope := damageRecoveryEnvelope{Machine: c, Recovery: recovery}
	if cp.State != "damage_fenced" || cp.ProjectID != m.ProjectID || cp.ResumeCommand == nil || !envelope.validFor(*cp.ResumeCommand) {
		return ErrConflict
	}
	if err = lockCheckpointReservations(ctx, tx, cp, *cp.ResumeCommand, false); err != nil {
		return err
	}
	request := stopRequestBytes(m.ID)
	requestHash := sha256.Sum256(request)
	var raw, hash, completion, report, reportHash, ack []byte
	var received, completed time.Time
	err = tx.QueryRowContext(ctx, `SELECT s.runtime_receipt,s.receipt_sha256,s.completion,s.completed_at,
 v.report,v.request_sha256,v.receipt,v.received_at
 FROM machine_stops s JOIN operations o ON o.id=s.operation_id AND o.project_id=$1
 JOIN machine_runtime_observations v ON v.machine_id=s.machine_id AND v.node_id=s.node_id
 AND v.operation_id=s.create_operation_id AND v.report_key=s.operation_id AND v.applied_revision=$7
 JOIN machine_reservations r ON r.machine_id=s.machine_id AND r.node_id=s.node_id
 JOIN checkpoint_damage_fences f ON f.project_id=o.project_id AND f.machine_id=s.machine_id AND f.node_id=s.node_id
 AND f.recovery_operation_id=s.create_operation_id AND f.recovery_sha256=s.command_sha256
 JOIN machine_checkpoints k ON k.id=f.checkpoint_id AND k.id=$9 AND k.machine_id=s.machine_id AND k.state='damage_fenced'
 WHERE s.machine_id=$2 AND s.node_id=$3 AND s.create_operation_id=$4 AND s.command_sha256=$5 AND s.operation_id=$6
 AND o.desired_state=$10::jsonb AND o.request_sha256=$11
 AND o.action='machine.stop' AND o.status='succeeded' AND o.revision=2 AND o.observed_state=s.runtime_receipt
 AND s.completed_at IS NOT NULL AND r.compute_released_at=s.completed_at AND r.disk_released_at IS NULL AND r.released_at IS NULL
 AND r.disk_mib=$8 AND f.recovery_source_disk_mib=$8 AND f.deletion_operation_id IS NULL
 AND (SELECT count(*) FROM operation_transitions t WHERE t.operation_id=o.id AND t.request_sha256=s.receipt_sha256
 AND t.observed_state=s.runtime_receipt AND t.resulting_revision=t.expected_revision+1 AND
 ((t.resulting_revision=1 AND t.target_status='running' AND t.transition_key='stop:running') OR
 (t.resulting_revision=2 AND t.target_status='succeeded' AND t.transition_key='stop:succeeded')))=2`,
		m.ProjectID, m.ID, m.NodeID, c.OperationID, b.digest, stop, m.ObservedRevision, c.ReservedDiskMiB, id, string(request), requestHash[:]).Scan(&raw, &hash, &completion, &completed, &report, &reportHash, &ack, &received)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrConflict
	}
	if err != nil {
		return err
	}
	var result StopResult
	if decodeStrictJSON(raw, &result) != nil || result.StopOperationID != stop || result.CommandSHA256 != b.digest || !b.matchesStatus(result.Status, true) || result.Status.StoppedAt == nil || !result.Status.StoppedAt.Truncate(time.Microsecond).Equal(*m.RuntimeStoppedAt) {
		return ErrConflict
	}
	if m.ObservedAt == nil || !m.ObservedAt.Equal(*m.RuntimeStoppedAt) || m.RuntimeStartedAt == nil || !m.RuntimeStartedAt.Equal(result.Status.StartedAt.Truncate(time.Microsecond)) {
		return ErrConflict
	}
	observation := RuntimeObservation{ReportKey: stop, OperationID: c.OperationID, CommandSHA256: b.digest, ObservedAt: *result.Status.StoppedAt, Status: result.Status}
	if !damageStopReport(observation, stop) {
		return ErrConflict
	}
	wantAck := ObservationReceipt{ReportKey: stop, OperationID: c.OperationID, MachineID: m.ID, NodeID: m.NodeID, CommandSHA: b.digest, ReportedState: "stopped", ObservedState: "stopped", Applied: true, ReceivedAt: received.UTC(), ReservationsHeld: true}
	wantCompletion := StopCompletion{MachineID: m.ID, NodeID: m.NodeID, OperationID: stop, CreateOperationID: c.OperationID, CommandSHA256: b.digest, ObservedState: "stopped", ComputeReleased: true, ReservationsHeld: true, CompletedAt: completed.UTC()}
	var gotAck ObservationReceipt
	var gotCompletion StopCompletion
	var gotReport RuntimeObservation
	if decodeStrictJSON(ack, &gotAck) != nil || gotAck != wantAck || decodeStrictJSON(completion, &gotCompletion) != nil || gotCompletion != wantCompletion || decodeStrictJSON(report, &gotReport) != nil {
		return ErrConflict
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(encoded)
	expected, err := json.Marshal(observation)
	if err != nil {
		return err
	}
	actual, err := json.Marshal(gotReport)
	reportDigest := sha256.Sum256(expected)
	if err != nil || !bytes.Equal(actual, expected) || !bytes.Equal(hash, digest[:]) || !bytes.Equal(reportHash, reportDigest[:]) {
		return ErrConflict
	}
	return nil
}
