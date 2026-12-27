package machines

import (
	"context"
	"database/sql"
	"errors"
)

// These are diagnostic reasons to retain a recovered checkpoint. The list
// never grants cleanup authority. It cannot observe live helper lanes, make
// a forensic decision or replace the locked checks at grant and apply.
func damageRetentionReasons(ctx context.Context, tx *sql.Tx, machine, checkpointID, recovery string) ([]string, error) {
	var node, generation, stop, resume string
	err := tx.QueryRowContext(ctx, `SELECT m.node_id,m.node_generation_sha256,COALESCE(s.operation_id,''),f.resume_operation_id
 FROM machines m JOIN checkpoint_damage_fences f ON f.machine_id=m.id AND f.project_id=m.project_id AND f.node_id=m.node_id
 LEFT JOIN machine_stops s ON s.machine_id=m.id AND s.node_id=m.node_id AND s.create_operation_id=m.current_operation_id AND s.completed_at IS NOT NULL
 AND s.command_sha256=f.recovery_sha256 AND m.observed_state='stopped' AND m.desired_state='stopped'
 WHERE m.id=$1 AND f.checkpoint_id=$2 AND m.current_operation_id=$3 AND f.recovery_operation_id=$3
 AND m.assignment_id=f.recovery_command #>> '{machine,assignment_id}'
 AND m.assignment_epoch::text=f.recovery_command #>> '{machine,assignment_epoch}'
 AND m.generation::text=f.recovery_command #>> '{machine,generation}'
 AND m.node_generation_sha256=f.recovery_command #>> '{machine,node_generation_sha256}'`, machine, checkpointID, recovery).Scan(&node, &generation, &stop, &resume)
	if errors.Is(err, sql.ErrNoRows) {
		return []string{"owner_changed"}, nil
	}
	if err != nil {
		return nil, err
	}
	reasons, err := damageReferenceReasons(ctx, tx, machine, node, generation, resume, checkpointID)
	if err != nil {
		return nil, err
	}
	if stop == "" {
		reasons = append(reasons, "stop_unconfirmed")
	}
	return reasons, nil
}

func damageReferenceReasons(ctx context.Context, tx *sql.Tx, machine, node, generation, resume, checkpointID string) ([]string, error) {
	var reasons []string
	// A fence receipt and a later successful startup are not resume receipts.
	// Include older attempts even when they fall outside the diagnosis page.
	rows, err := tx.QueryContext(ctx, `SELECT reason FROM (VALUES
 ('resume_receipt_missing', EXISTS(SELECT FROM checkpoint_resume_attempts a WHERE a.machine_id=$1 AND a.resume_receipt IS NULL)
 OR NOT EXISTS(SELECT FROM checkpoint_resume_attempts a WHERE a.machine_id=$1 AND a.operation_id=$4 AND a.node_id=$2 AND a.checkpoint_id=$5)),
 ('cold_recovery', EXISTS(SELECT FROM machine_checkpoint_cold_recoveries WHERE machine_id=$1 AND receipt IS NULL AND disposal_receipt IS NULL AND launch_recovery_receipt IS NULL AND contained_recovery_receipt IS NULL)),
 ('transition', EXISTS(SELECT FROM checkpoint_transition_lifecycle l JOIN checkpoint_resume_attempts a ON a.operation_id=l.resume_operation_id WHERE a.machine_id=$1 AND l.result IS NULL)
 OR EXISTS(SELECT FROM checkpoint_transition_preparations p LEFT JOIN checkpoint_transition_attempts t ON t.preparation_id=p.id WHERE p.machine_id=$1 AND
 ((t.operation_id IS NULL AND p.expires_at>statement_timestamp()) OR (t.operation_id IS NOT NULL AND t.result IS NULL AND NOT EXISTS(SELECT FROM checkpoint_transition_cancellations x WHERE x.resume_operation_id=t.operation_id))))),
 -- As in rebootCollectionBusyExcept, follow the machine across older
 -- checkpoints. Recovery, disposal and source cleanup settle separately.
 ('resume_retirement',EXISTS(SELECT FROM checkpoint_resume_retirements x JOIN machine_checkpoints c ON c.id=x.checkpoint_id WHERE c.machine_id=$1 AND x.result IS NULL AND x.refusal IS NULL)),
 ('resume_disposal',EXISTS(SELECT FROM checkpoint_resume_disposals x JOIN machine_checkpoints c ON c.id=x.checkpoint_id WHERE c.machine_id=$1 AND x.result IS NULL)),
 ('ordinary_disposal',EXISTS(SELECT FROM checkpoint_ordinary_resume_disposals x JOIN machine_checkpoints c ON c.id=x.checkpoint_id WHERE c.machine_id=$1 AND x.result IS NULL)),
 ('ordinary_cleanup',EXISTS(SELECT FROM checkpoint_ordinary_resume_cleanups x JOIN machine_checkpoints c ON c.id=x.checkpoint_id WHERE c.machine_id=$1 AND x.result IS NULL)),
 ('ordinary_recovery',EXISTS(SELECT FROM checkpoint_ordinary_resume_recoveries r JOIN machine_checkpoints c ON c.id=r.checkpoint_id WHERE c.machine_id=$1 AND
 (r.result IS NULL OR EXISTS(SELECT FROM checkpoint_ordinary_recovery_repairs x WHERE x.recovery_operation_id=r.operation_id AND x.result IS NULL)))),
 ('restore_reference',EXISTS(SELECT FROM snapshot_restore_references r JOIN disk_snapshots d ON d.id=r.snapshot_id WHERE r.released_at IS NULL AND (r.machine_id=$1 OR d.source_machine_id=$1))
 OR EXISTS(SELECT FROM publication_restore_references r JOIN snapshot_publications p ON p.id=r.publication_id JOIN disk_snapshots d ON d.id=p.snapshot_id WHERE r.released_at IS NULL AND (r.machine_id=$1 OR d.source_machine_id=$1))),
 ('publication_collection',EXISTS(SELECT FROM snapshot_publication_tombstones t JOIN snapshot_publications p ON p.id=t.publication_id
 JOIN disk_snapshots d ON d.id=p.snapshot_id WHERE d.source_machine_id=$1 AND t.revoked_at IS NULL AND t.collection_started_at IS NOT NULL AND t.collected_at IS NULL)),
 ('stop_pending',EXISTS(SELECT FROM machine_stops WHERE machine_id=$1 AND completed_at IS NULL)),
 ('delete_pending',EXISTS(SELECT FROM machine_deletions WHERE machine_id=$1 AND completed_at IS NULL)),
 ('exec_retirement',EXISTS(SELECT FROM exec_helper_retirements WHERE machine_id=$1 AND acknowledged IS NOT TRUE)),
 ('snapshot_capture',EXISTS(SELECT FROM disk_snapshots WHERE source_machine_id=$1 AND state='capturing')),
 ('file_transfer',EXISTS(SELECT FROM file_transfers WHERE machine_id=$1 AND COALESCE(body->>'phase','') NOT IN ('released','committed','canceled'))),
 ('terminal_session',EXISTS(SELECT FROM terminal_sessions WHERE machine_id=$1 AND phase<>'closed')),
 ('reboot',EXISTS(SELECT FROM machine_reboot_collections WHERE machine_id=$1 AND result IS NULL)
 OR EXISTS(SELECT FROM machine_reboot_retirements WHERE machine_id=$1 AND superseded_at IS NULL AND result IS NULL)
 -- Unreadable expirations keep the hold without aborting the operator report.
 OR EXISTS(SELECT FROM node_recovery_registrations WHERE node_id=$2 AND CASE
   WHEN registration->>'expires_at' ~ '^(19[789][0-9]|[2-9][0-9]{3})-[0-9]{2}-[0-9]{2}T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]([.][0-9]{1,9})?(Z|[+-]00:00)$'
    AND pg_input_is_valid(registration->>'expires_at','timestamp with time zone')
   THEN (registration->>'expires_at')::timestamptz>statement_timestamp()
   ELSE true END)),
 ('qualification',EXISTS(SELECT FROM node_qualifications WHERE node_id=$2 AND generation_sha256=$3 AND receipt IS NULL AND expires_at>statement_timestamp()))
 ) AS holds(reason,held) WHERE held ORDER BY reason`, machine, node, generation, resume, checkpointID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var reason string
		if err = rows.Scan(&reason); err != nil {
			return nil, err
		}
		reasons = append(reasons, reason)
	}
	return reasons, rows.Err()
}
