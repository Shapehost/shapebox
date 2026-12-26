package machines

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// teardownSnapshotEvidence is the control-plane side of the comparison with
// VerifyDeletedSnapshotHistoryAt. It proves neither fork deletion nor local files.
type teardownSnapshotEvidence struct {
	results         pairedAuditResults
	Binding         hostruntime.RecoverySnapshotBinding
	Capture, Delete hostruntime.SnapshotCommand
	Source          Command
	Manifest        hostruntime.SnapshotManifest
}

// Called in the administrator's read-only, repeatable-read inventory transaction
// with the generation from teardownQualification. Never filter to deleted rows:
// pending work or a disagreement over the source node blocks the entire set.
func teardownSnapshotHistory(ctx context.Context, tx *sql.Tx, node string, g hostruntime.HostGeneration) ([]teardownSnapshotEvidence, error) {
	if node == "" || !g.ValidQualificationGeneration() || g.Artifacts == nil {
		return nil, ErrConflict
	}
	rows, err := tx.QueryContext(ctx, `
 SELECT d.id,d.project_id,d.source_machine_id,d.create_operation_id,d.command,d.manifest,
   COALESCE(d.manifest_sha256,''),d.ready_at,d.deleted_at,COALESCE(r.disk_mib,0),
   COALESCE(d.state='deleted' AND d.node_id=$1 AND m.node_id=$1 AND m.project_id=d.project_id
     AND m.template_id=d.template_id AND m.operation_id=d.command->>'disk_owner_operation_id'
     AND m.desired_state='deleted' AND m.observed_state='deleted'
     AND r.released_at=d.deleted_at AND r.project_id=d.project_id AND r.node_id=$1
     AND NOT EXISTS(SELECT FROM snapshot_restore_references WHERE snapshot_id=d.id AND released_at IS NULL)
     AND NOT EXISTS(SELECT FROM snapshot_transfer_references WHERE snapshot_id=d.id AND released_at IS NULL),false)
 FROM disk_snapshots d
 LEFT JOIN machines m ON m.id=d.source_machine_id
 LEFT JOIN snapshot_reservations r ON r.snapshot_id=d.id
 WHERE d.node_id=$1 OR m.node_id=$1 OR d.command->>'source_node_id'=$1
 ORDER BY d.id COLLATE "C" LIMIT 513`, node)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type history struct {
		evidence       teardownSnapshotEvidence
		ready, deleted sql.NullTime
	}
	var pending []history
	for rows.Next() {
		var h history
		b := &h.evidence.Binding
		var op string
		var cmd, raw []byte
		var ok bool
		if err := rows.Scan(&b.SnapshotID, &b.ProjectID, &b.SourceMachineID, &op, &cmd, &raw, &b.ManifestSHA256, &h.ready, &h.deleted, &b.DiskMiB, &ok); err != nil {
			return nil, err
		}
		var manifest hostruntime.SnapshotManifest
		c := &h.evidence.Capture
		if !ok || len(pending) >= 512 || !h.ready.Valid || !h.deleted.Valid || h.deleted.Time.Before(h.ready.Time) ||
			len(cmd) > 65536 || decodeStrictJSON(cmd, c) != nil || !c.Valid() || c.Action != "create" || c.OperationID != op ||
			c.ProjectID != b.ProjectID || c.SourceMachineID != b.SourceMachineID || c.SnapshotID != b.SnapshotID ||
			c.SourceNodeID != node || c.SourceNodeGenerationSHA256 != g.SHA256() || c.QualifiedProfileSHA256 != g.ProfileSHA256 ||
			len(raw) > 65536 || decodeStrictJSON(raw, &manifest) != nil || !manifest.Valid() || manifest.SHA256() != b.ManifestSHA256 ||
			manifest.Command.SHA256() != c.SHA256() || (manifest.Root.Bytes+manifest.Data.Bytes+(1<<20)-1)>>20 != b.DiskMiB {
			return nil, ErrConflict
		}
		b.State = hostruntime.RecoverySnapshotDeleted
		h.evidence.Manifest = manifest
		pending = append(pending, h)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]teardownSnapshotEvidence, 0, len(pending))
	for _, h := range pending {
		e := h.evidence
		if err := teardownSnapshotSource(ctx, tx, &e, g); err != nil {
			return nil, err
		}
		if err := teardownSnapshotOperations(ctx, tx, &e, h.ready.Time, h.deleted.Time); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, nil
}

// The machine head may have changed since capture. Follow the historical
// incarnation and its acknowledged start and clean shutdown instead.
func teardownSnapshotSource(ctx context.Context, tx *sql.Tx, e *teardownSnapshotEvidence, g hostruntime.HostGeneration) error {
	c := e.Capture
	var payload, receipt, hash, report, reportHash, applied, completion []byte
	var completed time.Time
	var received sql.NullTime
	request := sha256.Sum256(stopRequestBytes(c.SourceMachineID))
	// The machine may have restarted since capture. Recover the last
	// applied revision of this incarnation, not the current machine head.
	err := tx.QueryRowContext(ctx, `
 SELECT ev.payload,s.runtime_receipt,s.receipt_sha256,s.completion,s.completed_at,
        v.report,v.request_sha256,v.receipt,v.received_at
 FROM machine_incarnations i
 JOIN operations start ON start.id=i.operation_id AND start.project_id=$10 AND start.status='succeeded'
 JOIN outbox_events ev ON ev.operation_id=i.operation_id AND start.action=ev.payload->>'action' AND ev.event_type='operation.requested' AND ev.operation_revision=0
 JOIN machine_command_receipts a ON a.operation_id=i.operation_id AND a.assignment_id=i.assignment_id
   AND a.machine_id=i.machine_id AND a.node_id=i.node_id AND a.command_sha256=$8
 JOIN machine_stops s ON s.create_operation_id=i.operation_id AND s.machine_id=i.machine_id AND s.node_id=i.node_id
   AND s.operation_id=$9 AND s.command_sha256=a.command_sha256 AND s.completed_at IS NOT NULL
 JOIN operations o ON o.id=s.operation_id AND o.project_id=$10 AND o.status='succeeded' AND o.action='machine.stop'
   AND o.desired_state=jsonb_build_object('machine_id',i.machine_id) AND o.observed_state=s.runtime_receipt
   AND o.request_sha256=$11 AND o.created_at<=s.requested_at AND s.completed_at<=$12
 JOIN LATERAL (SELECT report,request_sha256,receipt,received_at,machine_id,node_id,report_key
   FROM machine_runtime_observations WHERE operation_id=i.operation_id AND applied_revision IS NOT NULL
   ORDER BY applied_revision DESC LIMIT 1) v ON v.machine_id=i.machine_id AND v.node_id=i.node_id
   AND v.received_at BETWEEN s.requested_at AND s.completed_at
   AND v.report_key=v.report->>'report_key' AND v.report->'status'=s.runtime_receipt->'status'
 WHERE i.operation_id=$1 AND i.machine_id=$2 AND i.node_id=$3 AND i.node_generation_sha256=$4
 AND i.generation=$5 AND i.assignment_id=$6 AND i.assignment_epoch=$7 AND i.transition_canceled_at IS NULL`,
		c.SourceStartOperationID, c.SourceMachineID, c.SourceNodeID, c.SourceNodeGenerationSHA256, c.SourceGeneration, c.SourceAssignmentID, c.SourceAssignmentEpoch, c.SourceStartCommandSHA256, c.StopOperationID, c.ProjectID, request[:], c.IssuedAt).Scan(&payload, &receipt, &hash, &completion, &completed, &report, &reportHash, &applied, &received)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrConflict
	}
	if err != nil {
		return err
	}
	var start Command
	var artifacts hostruntime.RuntimeArtifacts
	if len(payload) > 65536 || decodeStrictJSON(payload, &start) != nil || !start.Valid() || start.SHA256() != c.SourceStartCommandSHA256 ||
		start.MachineID != c.SourceMachineID || start.OperationID != c.SourceStartOperationID || start.NodeID != c.SourceNodeID ||
		start.NodeGeneration != c.SourceNodeGenerationSHA256 || start.Generation != c.SourceGeneration || start.AssignmentID != c.SourceAssignmentID || start.Epoch != c.SourceAssignmentEpoch ||
		start.Template.ArtifactPolicyID != c.ArtifactPolicyID || start.Template.RuntimeProfileSHA256 != c.RuntimeProfileSHA256 ||
		!sameCheckpointJSON(start.Template.RuntimeProfile, c.RuntimeProfile) || decodeStrictJSON(start.Artifacts, &artifacts) != nil || !sameCheckpointJSON(artifacts, g.Artifacts) ||
		artifacts.Kernel != c.KernelSHA256 || artifacts.RootFS != c.RootFSSHA256 || artifacts.DataDisk != c.DataDiskSHA256 || artifacts.Initrd != c.InitrdSHA256 {
		return ErrConflict
	}
	owner := start.DiskOwnerOperationID
	if owner == "" {
		owner = start.OperationID
	}
	var stop StopResult
	if owner != c.DiskOwnerOperationID || !teardownHashedJSON(receipt, hash, &stop) || stop.StopOperationID != c.StopOperationID ||
		stop.CommandSHA256 != c.SourceStartCommandSHA256 || stop.Status.CommandSHA256 != stop.CommandSHA256 || stop.Status.OperationID != start.OperationID ||
		!stop.Status.ValidObservation() || stop.Status.State != "stopped" || !stop.Status.StartedSuccessfully() ||
		!start.MatchesCheckpointRuntime(stop.Status) || !commandRuntimeProfileMatches(start, stop.Status) || stop.Status.NetworkMode != start.Template.EffectiveNetworkMode() {
		return ErrConflict
	}
	var observation RuntimeObservation
	var done StopCompletion
	want := StopCompletion{ComputeReleased: true, MachineID: start.MachineID, OperationID: c.StopOperationID, CreateOperationID: start.OperationID, NodeID: start.NodeID, CommandSHA256: stop.CommandSHA256, ObservedState: "stopped", ReservationsHeld: true, CompletedAt: completed.UTC()}
	if !teardownHashedJSON(report, reportHash, &observation) || observation.ObservedAt.IsZero() || observation.OperationID != start.OperationID || observation.CommandSHA256 != stop.CommandSHA256 ||
		!teardownAppliedReceipt(applied, received, start.MachineID, start.NodeID, observation) ||
		len(completion) > 65536 || decodeStrictJSON(completion, &done) != nil || done != want {
		return ErrConflict
	}
	proof := stop.Status.Shutdown
	if proof == nil || proof.StopOperationID != c.StopOperationID || proof.Forced || proof.Outcome != "guest_shutdown_observed" ||
		hostruntime.ShutdownEvidenceSHA256(*proof) != c.ShutdownEvidenceSHA256 || proof.RootFilesystem == nil || proof.DataFilesystem == nil ||
		!proof.RootFilesystem.Valid() || !proof.DataFilesystem.Valid() || proof.RootFilesystem.FilesystemBytes != e.Manifest.Root.Bytes || proof.DataFilesystem.FilesystemBytes != e.Manifest.Data.Bytes {
		return ErrConflict
	}
	e.Source = start
	return nil
}

func teardownSnapshotOperations(ctx context.Context, tx *sql.Tx, e *teardownSnapshotEvidence, ready, deleted time.Time) error {
	// snapshotRequest hashes the compact JSON target, not the JSONB
	// rendering. Create targets the machine and delete targets the pair.
	create, _ := json.Marshal(map[string]string{"target": e.Binding.SourceMachineID})
	remove, _ := json.Marshal(map[string]string{"target": e.Binding.SnapshotID})
	createHash, deleteHash := sha256.Sum256(create), sha256.Sum256(remove)
	rows, err := tx.QueryContext(ctx, `
 SELECT s.action,s.operation_id,s.command,s.command_sha256,s.result,s.result_sha256,s.completion,s.completed_at,o.created_at
 FROM snapshot_operations s
 JOIN operations o ON o.id=s.operation_id AND o.project_id=$3 AND o.status='succeeded' AND o.action='snapshot.'||s.action
 AND o.observed_state=s.result AND o.created_at<=s.requested_at AND s.requested_at<=s.completed_at
 AND (s.action<>'create' OR EXISTS (
   SELECT FROM disk_snapshots d WHERE d.id=s.snapshot_id AND d.create_operation_id=s.operation_id
   AND d.created_at BETWEEN o.created_at AND s.requested_at))
 AND o.request_sha256=CASE WHEN s.action='create' THEN $5::bytea ELSE $6::bytea END
 AND o.desired_state=jsonb_build_object('target',CASE WHEN s.action='create' THEN $4::text ELSE $1::text END)
 JOIN outbox_events ev ON ev.operation_id=s.operation_id AND ev.event_type='operation.requested' AND ev.operation_revision=0 AND ev.payload=s.command
 WHERE s.snapshot_id=$1 AND s.node_id=$2 AND s.completed_at IS NOT NULL
 AND s.completion->'disk_reservation_held'=to_jsonb(s.action='create')
 ORDER BY s.action COLLATE "C"`, e.Binding.SnapshotID, e.Capture.SourceNodeID, e.Binding.ProjectID, e.Binding.SourceMachineID, createHash[:], deleteHash[:])
	if err != nil {
		return err
	}
	defer rows.Close()
	count := 0
	for rows.Next() {
		var action, id, digest string
		var command, result, hash, completion []byte
		var at, admitted time.Time
		if err := rows.Scan(&action, &id, &command, &digest, &result, &hash, &completion, &at, &admitted); err != nil {
			return err
		}
		var c hostruntime.SnapshotCommand
		var r hostruntime.SnapshotResult
		var done SnapshotCompletion
		if len(command) > 65536 || decodeStrictJSON(command, &c) != nil || c.OperationID != id || c.Action != action || c.SHA256() != digest || c.IssuedAt.After(admitted) ||
			!teardownHashedJSON(result, hash, &r) || r.ValidateFor(c) != nil || r.ManifestSHA256 != e.Binding.ManifestSHA256 ||
			len(completion) > 65536 || decodeStrictJSON(completion, &done) != nil || done.OperationID != id || done.SnapshotID != e.Binding.SnapshotID ||
			done.CommandSHA256 != digest || done.ManifestSHA256 != r.ManifestSHA256 || done.State != r.State || done.DiskReservationHeld != (action == "create") || !done.CompletedAt.Equal(at) {
			return ErrConflict
		}
		if count == 0 && action == "create" && digest == e.Capture.SHA256() && at.Equal(ready) {
			e.results.captureID, e.results.captureHash = id, hex.EncodeToString(hash)
			count++
		} else if count == 1 && action == "delete" && at.Equal(deleted) && !c.IssuedAt.Before(ready) && !c.IssuedAt.Before(r.Manifest.CreatedAt) {
			e.results.deleteID, e.results.deleteHash = id, hex.EncodeToString(hash)
			e.Delete = c
			count++
		} else {
			return ErrConflict
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if count != 2 {
		return ErrConflict
	}
	return nil
}
