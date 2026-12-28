package machines

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/teardownproof"
)

// Read without registration locks. Checkpoint, publication restore and reboot
// histories still require separate evidence and cannot pass this path.
func (evidence *teardownInventoryEvidence) teardownOwnerDeletion(ctx context.Context, tx *sql.Tx, owner hostruntime.RecoveryOwnerClaim, node, generation string, captures int, fork hostruntime.RecoveryRestoreBinding) error {
	var r rebootDeletedOwnerRow
	var completion []byte
	var completedAt time.Time
	// CompleteStop and CompleteDelete each advance a pending operation twice.
	// Restart clears the prior compute release. For a successful boot only
	// the head stop can release compute before deletion. Without a stop row
	// the spontaneous terminal keeps compute until CompleteDelete.
	request := sha256.Sum256(deleteRequestBytes(owner.MachineID))
	err := tx.QueryRowContext(ctx, `
 SELECT m.project_id,m.operation_id,m.node_id,m.desired_state,m.observed_state,m.current_operation_id,
   h.node_id,h.released_at IS NOT NULL AND h.compute_released_at IS NOT NULL,h.reboot_storage_release_receipt IS NULL,
   EXISTS(SELECT FROM machine_incarnations WHERE machine_id=m.id AND node_generation_sha256=$2),
   EXISTS(SELECT FROM machine_reboot_retirements WHERE machine_id=m.id),
   EXISTS(SELECT FROM machine_reboot_collections WHERE machine_id=m.id),
   EXISTS(SELECT FROM machine_checkpoints WHERE machine_id=m.id),
   d.operation_id,d.create_operation_id,d.node_id,d.command_sha256,d.completed_at,d.completion,
   d.receipt_sha256,d.runtime_receipt,o.status,o.action,o.project_id
 FROM machines m JOIN machine_reservations h ON h.machine_id=m.id
 JOIN machine_deletions d ON d.machine_id=m.id
 LEFT JOIN machine_stops head_stop ON head_stop.machine_id=m.id AND head_stop.create_operation_id=d.create_operation_id
 JOIN operations o ON o.id=d.operation_id AND o.revision=2 AND o.observed_state=d.runtime_receipt
   AND o.desired_state=jsonb_build_object('machine_id',m.id) AND o.request_sha256=$5
   AND o.created_at<=d.requested_at AND d.requested_at<=d.completed_at
   AND d.completed_at=h.released_at
   AND h.compute_released_at=CASE WHEN head_stop.operation_id IS NULL THEN d.completed_at ELSE head_stop.completed_at END
 WHERE m.id=$1 AND (SELECT count(*) FROM disk_snapshots WHERE source_machine_id=m.id)=$3
 AND NOT EXISTS(SELECT FROM operations op WHERE op.project_id=m.project_id AND op.action='machine.stop'
   AND op.desired_state->>'machine_id'=m.id AND NOT EXISTS(
     SELECT FROM machine_stops s WHERE s.operation_id=op.id AND s.machine_id=m.id))
 AND NOT EXISTS(SELECT FROM snapshot_restore_references WHERE (machine_id=m.id OR operation_id=m.operation_id)
   AND (snapshot_id<>$4 OR machine_id<>m.id OR operation_id<>m.operation_id OR released_at IS NULL))
 AND NOT EXISTS(SELECT FROM publication_restore_references WHERE machine_id=m.id OR operation_id=m.operation_id)`, owner.MachineID, generation, captures, fork.SnapshotID, request[:]).Scan(
		&r.project, &r.operation, &r.node, &r.desired, &r.observed, &r.current, &r.reserved, &r.released, &r.unreceipted,
		&r.incarnated, &r.retired, &r.collected, &r.history, &r.deleteOperation, &r.head, &r.deleteNode, &r.command,
		&completedAt, &completion, &r.receiptSHA, &r.runtimeReceipt, &r.opStatus, &r.opAction, &r.opProject)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrConflict
	}
	if err != nil {
		return err
	}
	// CompleteDelete records the current head, even when the owner is
	// an earlier incarnation, and releases the reservation in the same step.
	var done DeletionCompletion
	if !decodeAssignmentObject(completion, &done) || !done.CompletedAt.Equal(completedAt) ||
		done.MachineID != owner.MachineID || done.OperationID != r.deleteOperation ||
		done.CreateOperationID != r.head || done.NodeID != node || done.CommandSHA256 != r.command ||
		done.ObservedState != "deleted" || !done.ResourcesReleased {
		return ErrConflict
	}
	r.completed = !completedAt.IsZero()
	_, receipt, err := rebootDeletedOwnerBinding(r, owner.OwnerOperationID, owner.ProjectID, node)
	if err != nil {
		return err
	}
	if err := evidence.teardownOrdinaryCommands(ctx, tx, owner, node, generation, receipt, fork); err != nil {
		return err
	}
	// Captures and local restores must match the independent node journal.
	// Ordinary disks instead need an externally authenticated assignment.
	if captures == 0 && fork.OperationID == "" {
		evidence.ordinary = append(evidence.ordinary, teardownproof.Assignment{
			OwnerOperationID: owner.OwnerOperationID, ProjectID: owner.ProjectID, MachineID: owner.MachineID,
			HeadOperationID: receipt.OriginalOperationID, CommandSHA256: receipt.CommandSHA256,
		})
	}
	return nil
}

// The prior lineage check covers every incarnation. Keep the joins optional
// so missing command, acknowledgement or observation evidence cannot hide one.
func (evidence *teardownInventoryEvidence) teardownOrdinaryCommands(ctx context.Context, tx *sql.Tx, owner hostruntime.RecoveryOwnerClaim, node, generation string, deletion hostruntime.DeleteReceipt, fork hostruntime.RecoveryRestoreBinding) error {
	request := sha256.Sum256(stopRequestBytes(owner.MachineID))
	// Delete can request its own stop only for the incarnation it deletes.
	implicitBody, _ := json.Marshal(map[string]string{"machine_id": owner.MachineID, "delete_operation_id": deletion.DeleteOperationID})
	implicit := sha256.Sum256(implicitBody)
	rows, err := tx.QueryContext(ctx, `
 SELECT i.operation_id,i.assignment_id,i.generation,e.payload,COALESCE(a.command_sha256,''),
   COALESCE(o.action,''),v.report,v.request_sha256,COALESCE(v.report_key,''),v.receipt,v.received_at,
   COALESCE(v.applied_revision,0),m.observed_revision,
   s.operation_id,s.runtime_receipt,s.receipt_sha256,s.completion,s.requested_at,s.completed_at,
   LEAD(a.received_at,1,d.completed_at) OVER (ORDER BY i.generation),
   s.completed_at IS NOT NULL AND s.command_sha256 IS NOT DISTINCT FROM a.command_sha256 AND so.id IS NOT NULL
 FROM machine_incarnations i JOIN machines m ON m.id=i.machine_id
 LEFT JOIN machine_deletions d ON d.machine_id=i.machine_id
 LEFT JOIN operations o ON o.id=i.operation_id AND o.project_id=m.project_id AND o.status='succeeded'
   AND ((i.generation=1 AND o.action='machine.create' AND o.desired_state->>'template_id'=m.template_id)
     OR (i.generation=1 AND o.action='machine.restore' AND o.desired_state->>'target'=$2)
     OR (i.generation>1 AND o.desired_state->>'machine_id'=m.id))
 LEFT JOIN outbox_events e ON e.operation_id=i.operation_id AND e.event_type='operation.requested' AND e.operation_revision=0
 LEFT JOIN machine_command_receipts a ON a.operation_id=i.operation_id AND a.assignment_id=i.assignment_id
   AND a.machine_id=i.machine_id AND a.node_id=i.node_id
 LEFT JOIN LATERAL (SELECT * FROM machine_runtime_observations
   WHERE operation_id=i.operation_id AND applied_revision IS NOT NULL ORDER BY applied_revision DESC LIMIT 1) v
   ON v.machine_id=i.machine_id AND v.node_id=i.node_id
 LEFT JOIN machine_stops s ON s.create_operation_id=i.operation_id
 LEFT JOIN operations so ON so.id=s.operation_id AND so.project_id=m.project_id AND so.action='machine.stop'
   AND s.machine_id=i.machine_id AND s.node_id=i.node_id
   AND ((so.desired_state=jsonb_build_object('machine_id',s.machine_id) AND so.request_sha256=$3)
     OR (d.create_operation_id=i.operation_id AND d.operation_id=$4
       AND so.idempotency_key='delete:'||d.operation_id
       AND so.desired_state=jsonb_build_object('machine_id',s.machine_id,'delete_operation_id',d.operation_id)
       AND so.request_sha256=$5))
   AND so.created_at<=s.requested_at AND s.requested_at<=s.completed_at
   AND so.status='succeeded' AND so.revision=2 AND so.observed_state=s.runtime_receipt
 WHERE i.machine_id=$1 ORDER BY i.generation`, owner.MachineID, fork.SnapshotID, request[:], deletion.DeleteOperationID, implicit[:])
	if err != nil {
		return err
	}
	defer rows.Close()
	var initial Command
	var previous, digest string
	var lastRevision int64
	var terminal, previousForkStop hostruntime.PersistentStatus
	for rows.Next() {
		var id, assignment, ack, action, key string
		var stopID sql.NullString
		var number, revision, deletedRevision int64
		var command, report, reportHash, receipt, result, resultHash []byte
		var received, requestedAt, completedAt, stopDeadline sql.NullTime
		var completion []byte
		var completed bool
		if err := rows.Scan(&id, &assignment, &number, &command, &ack, &action, &report, &reportHash, &key, &receipt, &received, &revision, &deletedRevision, &stopID, &result, &resultHash, &completion, &requestedAt, &completedAt, &stopDeadline, &completed); err != nil {
			return err
		}
		var c Command
		if len(command) > 65536 || decodeStrictJSON(command, &c) != nil || !c.Valid() || c.OperationID != id || c.MachineID != owner.MachineID ||
			c.AssignmentID != assignment || c.Generation != number || c.NodeID != node || c.NodeGeneration != generation || c.Action != action || c.SHA256() != ack ||
			c.PreviousOperationID != previous || c.PreviousCommandSHA256 != digest || c.ColdOrigin != nil || c.PublicationRestore != nil {
			return ErrConflict
		}
		if number == 1 {
			if id != owner.OwnerOperationID {
				return ErrConflict
			}
			if fork.OperationID != "" {
				binding, err := teardownRestoreBinding(c)
				if err != nil || binding != fork || c.RestoreProjectID != owner.ProjectID {
					return ErrConflict
				}
			} else if c.Version != 1 {
				return ErrConflict
			}
			initial = c
		} else if c.Version != 2 || c.DiskOwnerOperationID != owner.OwnerOperationID || c.RestoreProjectID != initial.RestoreProjectID ||
			c.SnapshotID != initial.SnapshotID || c.SnapshotManifestSHA256 != initial.SnapshotManifestSHA256 || !sameCheckpointJSON(c.RestoreIdentity, initial.RestoreIdentity) {
			return ErrConflict
		}
		previous, digest = id, ack
		var obs RuntimeObservation
		if !teardownHashedJSON(report, reportHash, &obs) || obs.ReportKey != key || obs.OperationID != id || obs.CommandSHA256 != ack || obs.ObservedAt.IsZero() ||
			!teardownAppliedReceipt(receipt, received, owner.MachineID, node, obs) {
			return ErrConflict
		}
		status := obs.Status
		if !status.ValidObservation() || !status.StartedSuccessfully() || status.OperationID != id || status.CommandSHA256 != ack || status.State != "stopped" ||
			!commandRuntimeProfileMatches(c, status) || status.NetworkMode != c.Template.EffectiveNetworkMode() ||
			status.ProfileSHA256 != deletion.ProfileSHA256 || status.StoppedAt == nil || deletion.DeletedAt.Before(*status.StoppedAt) {
			return ErrConflict
		}
		// A terminal spontaneous stop may lack an operation. Every
		// recorded stop must have settled before the next acknowledgment
		// or, on the last incarnation, before deletion completed.
		stop := stopID.String
		if stopID.Valid || fork.OperationID != "" {
			// A spontaneous report may precede Stop. A shutdown naming
			// this request cannot have reached the store before it.
			if status.Shutdown != nil && (!requestedAt.Valid || !received.Valid || received.Time.Before(requestedAt.Time)) {
				return ErrConflict
			}
			var done StopCompletion
			if !completedAt.Valid || !received.Valid || completedAt.Time.Before(received.Time) ||
				!stopDeadline.Valid || completedAt.Time.After(stopDeadline.Time) ||
				!decodeAssignmentObject(completion, &done) ||
				!done.CompletedAt.Equal(completedAt.Time) || !done.ComputeReleased || !done.ReservationsHeld ||
				done.OperationID != stop || done.CreateOperationID != id || done.MachineID != owner.MachineID ||
				done.NodeID != node || done.CommandSHA256 != ack || done.ObservedState != "stopped" {
				return ErrConflict
			}
		}
		if fork.OperationID != "" {
			if status.Shutdown == nil || (previousForkStop.StoppedAt != nil &&
				(status.Evidence.RuntimeUID != previousForkStop.Evidence.RuntimeUID || status.StartedAt.Before(*previousForkStop.StoppedAt))) {
				return ErrConflict
			}
			previousForkStop = status
		}
		head := id == deletion.OriginalOperationID
		if head {
			terminal = status
		}
		if revision <= lastRevision || revision >= deletedRevision || head != (revision == deletedRevision-1) {
			return ErrConflict
		}
		lastRevision = revision
		// Only a spontaneous terminal stop can lack a machine_stops row.
		if head && !stopID.Valid && status.Shutdown == nil {
			continue
		}
		var sr StopResult
		if !completed || !commandID.MatchString(stop) || !teardownHashedJSON(result, resultHash, &sr) ||
			sr.StopOperationID != stop || sr.CommandSHA256 != ack || (status.Shutdown != nil && status.Shutdown.StopOperationID != stop) ||
			!sameCheckpointJSON(sr.Status, status) {
			return ErrConflict
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if previous != deletion.OriginalOperationID || digest != deletion.CommandSHA256 {
		return ErrConflict
	}
	if fork.OperationID != "" {
		if err := teardownForkReports(ctx, tx, owner.MachineID, node, lastRevision); err != nil {
			return err
		}
	}
	return evidence.record(owner, generation, terminal, deletion)
}

// ObserveRuntime records the first success on the operation, then advances
// the machine revision for each applied observation. A fork that only ever
// reported stopped could not have obtained its stop grant while running.
// Match its immutable identity across every applied report,
// allowing live inspection counters to change. Late, unapplied reports are
// historical and never establish ownership.
func teardownForkReports(ctx context.Context, tx *sql.Tx, machine, node string, lastRevision int64) error {
	rows, err := tx.QueryContext(ctx, `
 SELECT v.operation_id,v.report_key,v.report,v.request_sha256,v.receipt,v.received_at,
   v.applied_revision,i.generation,(v.report=o.observed_state) IS TRUE
 FROM machine_runtime_observations v
 JOIN machine_incarnations i ON i.operation_id=v.operation_id AND i.machine_id=v.machine_id AND i.node_id=v.node_id
 JOIN operations o ON o.id=i.operation_id
 WHERE v.machine_id=$1 AND v.node_id=$2 AND v.applied_revision IS NOT NULL
 ORDER BY v.applied_revision`, machine, node)
	if err != nil {
		return err
	}
	defer rows.Close()
	var revision, generation int64
	var running hostruntime.PersistentStatus
	var observed time.Time
	for rows.Next() {
		var id, key string
		var report, hash, receipt []byte
		var received sql.NullTime
		var rev, gen int64
		var first bool
		if err := rows.Scan(&id, &key, &report, &hash, &receipt, &received, &rev, &gen, &first); err != nil {
			return err
		}
		revision++
		var obs RuntimeObservation
		if rev != revision || gen != generation+1 || !teardownHashedJSON(report, hash, &obs) ||
			obs.OperationID != id || obs.ReportKey != key || obs.ObservedAt.After(received.Time.Add(5*time.Second)) ||
			!teardownAppliedReceipt(receipt, received, machine, node, obs) {
			return ErrConflict
		}
		st := obs.Status
		if !st.ValidObservation() || !st.StartedSuccessfully() || st.OperationID != id || st.CommandSHA256 != obs.CommandSHA256 ||
			first != (running.OperationID == "") || obs.ObservedAt.Before(st.StartedAt) {
			return ErrConflict
		}
		if !first && (st.OperationID != running.OperationID || st.CommandSHA256 != running.CommandSHA256 ||
			st.ProfileSHA256 != running.ProfileSHA256 || !st.StartedAt.Equal(running.StartedAt) ||
			st.Evidence.RuntimeUID != running.Evidence.RuntimeUID || st.GuestBootID != running.GuestBootID ||
			st.NetworkMode != running.NetworkMode || st.RuntimeProfileSHA256 != running.RuntimeProfileSHA256) {
			return ErrConflict
		}
		if st.State == "running" {
			if !first && !obs.ObservedAt.After(observed) {
				return ErrConflict
			}
			running, observed = st, obs.ObservedAt
		} else {
			if first || st.StoppedAt.Before(observed) || obs.ObservedAt.Before(*st.StoppedAt) {
				return ErrConflict
			}
			generation++
			running = hostruntime.PersistentStatus{}
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if revision != lastRevision || running.OperationID != "" {
		return ErrConflict
	}
	return nil
}

func teardownHashedJSON(raw, digest []byte, out any) bool {
	if len(raw) > 65536 || decodeStrictJSON(raw, out) != nil {
		return false
	}
	canonical, err := json.Marshal(out)
	sum := sha256.Sum256(canonical)
	return err == nil && bytes.Equal(sum[:], digest)
}

// ObserveRuntime persists the report and its replay receipt together. A row
// with an applied revision must agree with the receipt returned to the node.
func teardownAppliedReceipt(raw []byte, received sql.NullTime, machine, node string, obs RuntimeObservation) bool {
	var receipt ObservationReceipt
	return received.Valid && len(raw) <= 65536 && decodeStrictJSON(raw, &receipt) == nil &&
		receipt.Applied && receipt.ReservationsHeld && receipt.ReceivedAt.Equal(received.Time) &&
		receipt.ReportKey == obs.ReportKey && receipt.OperationID == obs.OperationID &&
		receipt.MachineID == machine && receipt.NodeID == node && receipt.CommandSHA == obs.CommandSHA256 &&
		receipt.ReportedState == obs.Status.State && receipt.ObservedState == obs.Status.State
}
