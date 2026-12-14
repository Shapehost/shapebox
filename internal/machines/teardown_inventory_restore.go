package machines

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// teardownRestoreBinding derives the local restore.json binding from the
// original owner command only. Publication imports have separate evidence.
func teardownRestoreBinding(c Command) (hostruntime.RecoveryRestoreBinding, error) {
	spec, err := c.SnapshotRestoreSpec()
	if err != nil {
		return hostruntime.RecoveryRestoreBinding{}, ErrConflict
	}
	return hostruntime.RecoveryRestoreBinding{
		OperationID: c.OperationID, CommandSHA256: spec.CommandSHA256,
		SnapshotID: c.SnapshotID, ManifestSHA256: c.SnapshotManifestSHA256,
		SpecSHA256: spec.SHA256(),
	}, nil
}

// teardownSnapshotRestores takes a verified source and deleted snapshot from
// the same read-only snapshot. The owner walk separately verifies each fork's
// stop and deletion history and must account for every returned binding.
func teardownSnapshotRestores(ctx context.Context, tx *sql.Tx, source Command, manifest hostruntime.SnapshotManifest) ([]hostruntime.RecoveryRestoreBinding, error) {
	sc := manifest.Command
	var sourceArtifacts hostruntime.RuntimeArtifacts
	if decodeStrictJSON(source.Artifacts, &sourceArtifacts) != nil || !source.Valid() || !manifest.Valid() || source.OperationID != sc.SourceStartOperationID ||
		source.SHA256() != sc.SourceStartCommandSHA256 || source.MachineID != sc.SourceMachineID ||
		source.NodeID != sc.SourceNodeID || source.NodeGeneration != sc.SourceNodeGenerationSHA256 {
		return nil, ErrConflict
	}
	target, _ := json.Marshal(map[string]string{"target": sc.SnapshotID})
	requestHash := sha256.Sum256(target)
	digest := manifest.SHA256()
	// Take the union of requested and referenced restores. A missing or
	// redirected reference must not hide a fork. Every reference has an
	// operations FK, even when its operation no longer names this snapshot.
	rows, err := tx.QueryContext(ctx, `
 SELECT o.id, e.payload, COALESCE(a.command_sha256,''), COALESCE(i.assignment_id,''), COALESCE(m.id,''),
   v.report,v.request_sha256,COALESCE(v.report_key,''),v.receipt,v.received_at,
   o.action='machine.restore' AND o.status='succeeded' AND o.project_id=$2
   AND o.desired_state=$3::jsonb AND o.request_sha256=$4
   AND r.released_at IS NOT NULL AND d.id IS NOT NULL
   AND h.released_at IS NOT NULL AND h.compute_released_at IS NOT NULL
   AND i.operation_id IS NOT NULL
   AND NOT EXISTS (SELECT FROM publication_restore_references p WHERE p.machine_id=m.id OR p.operation_id=o.id)
 FROM operations o LEFT JOIN snapshot_restore_references r ON r.operation_id=o.id
 LEFT JOIN disk_snapshots d ON d.id=r.snapshot_id AND d.id=$1 AND d.project_id=$2 AND d.node_id=$5
   AND r.released_at BETWEEN d.ready_at AND d.deleted_at
   AND d.state='deleted' AND d.manifest_sha256=$6 AND d.source_machine_id=$7
 LEFT JOIN machines m ON m.id=r.machine_id AND m.operation_id=o.id AND m.project_id=d.project_id
   AND m.node_id=d.node_id AND m.node_generation_sha256=$8 AND m.template_id=d.template_id
   AND m.desired_state='deleted' AND m.observed_state='deleted' AND m.id<>d.source_machine_id
 LEFT JOIN machine_reservations h ON h.machine_id=m.id AND h.node_id=m.node_id AND h.project_id=m.project_id
 LEFT JOIN machine_incarnations i ON i.operation_id=o.id AND i.machine_id=m.id AND i.node_id=m.node_id
   AND i.node_generation_sha256=$8 AND i.generation=1 AND i.assignment_epoch=1
   AND i.previous_operation_id IS NULL AND i.transition_canceled_at IS NULL
 LEFT JOIN machine_command_receipts a ON a.operation_id=i.operation_id AND a.assignment_id=i.assignment_id
   AND a.machine_id=i.machine_id AND a.node_id=i.node_id
 LEFT JOIN machine_runtime_observations v ON v.operation_id=o.id AND v.machine_id=m.id AND v.node_id=m.node_id
   AND v.applied_revision IS NOT NULL AND v.received_at=r.released_at AND v.report=o.observed_state
 LEFT JOIN outbox_events e ON e.operation_id=o.id AND e.event_type='operation.requested' AND e.operation_revision=0
 WHERE r.snapshot_id=$1 OR (o.action='machine.restore' AND o.desired_state->>'target'=$1)
 ORDER BY o.id COLLATE "C" LIMIT 1025`,
		sc.SnapshotID, sc.ProjectID, string(target), requestHash[:], source.NodeID, digest, source.MachineID, source.NodeGeneration)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var bindings []hostruntime.RecoveryRestoreBinding
	for rows.Next() {
		var operation, ack, assignment, machine, key string
		var raw, report, hash, receipt []byte
		var received sql.NullTime
		var ok bool
		if err := rows.Scan(&operation, &raw, &ack, &assignment, &machine, &report, &hash, &key, &receipt, &received, &ok); err != nil {
			return nil, err
		}
		var c Command
		if !ok || len(bindings) >= 1024 || len(raw) > 65536 || decodeStrictJSON(raw, &c) != nil ||
			c.OperationID != operation || c.AssignmentID != assignment || c.MachineID != machine ||
			c.RestoreProjectID != sc.ProjectID || c.NodeID != source.NodeID || c.NodeGeneration != source.NodeGeneration ||
			c.SnapshotID != sc.SnapshotID || c.SnapshotManifestSHA256 != digest || !c.Template.Equal(source.Template) {
			return nil, ErrConflict
		}
		var artifacts hostruntime.RuntimeArtifacts
		if decodeStrictJSON(c.Artifacts, &artifacts) != nil || artifacts != sourceArtifacts {
			return nil, ErrConflict
		}
		binding, err := teardownRestoreBinding(c)
		if err != nil || binding.CommandSHA256 != ack {
			return nil, ErrConflict
		}
		// ObserveRuntime releases the reference at the same database time
		// that it records a successful applied start for this operation.
		var obs RuntimeObservation
		if !teardownHashedJSON(report, hash, &obs) || obs.ReportKey != key || obs.ObservedAt.IsZero() ||
			!teardownAppliedReceipt(receipt, received, machine, source.NodeID, obs) ||
			obs.OperationID != operation || obs.CommandSHA256 != ack || obs.Status.OperationID != operation ||
			obs.Status.CommandSHA256 != ack || !obs.Status.ValidObservation() || !obs.Status.StartedSuccessfully() ||
			obs.Status.StartedAt.Before(manifest.CreatedAt) || !commandRuntimeProfileMatches(c, obs.Status) || obs.Status.NetworkMode != c.Template.EffectiveNetworkMode() {
			return nil, ErrConflict
		}
		bindings = append(bindings, binding)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return bindings, nil
}
