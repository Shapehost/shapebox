//go:build integration

package machines

import (
	"database/sql"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

func TestTeardownStoppedCheckpoint(t *testing.T) {
	for _, variant := range []string{"stop-completed", "two-resumes"} {
		t.Run(variant, func(t *testing.T) {
			f := newRebootCheckpointDeletedCP(t, variant, nil)
			tx, err := f.db.BeginTx(f.ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			owner := hostruntime.RecoveryOwnerClaim{OwnerOperationID: f.start.OperationID, ProjectID: execProject, MachineID: f.machine}
			proof := new(teardownInventoryEvidence)
			if err = proof.teardownDeletedOwners(f.ctx, tx, f.start.NodeID, f.input.Registration.OldGeneration, []hostruntime.RecoveryOwnerClaim{owner}); err != nil {
				t.Fatal(err)
			}
			var raw []byte
			if err = tx.QueryRowContext(f.ctx, "SELECT runtime_receipt FROM machine_stops WHERE machine_id=$1 AND create_operation_id=$2", f.machine, f.command.StartOperationID).Scan(&raw); err != nil {
				t.Fatal(err)
			}
			var stop StopResult
			if decodeStrictJSON(raw, &stop) != nil {
				t.Fatal("missing stop")
			}
			expected := teardownTerminalProof{Owner: owner, HeadOperationID: f.command.StartOperationID,
				GenerationSHA256: f.start.NodeGeneration, StopSHA256: checkpointDeletedDigest(stop.Status),
				DeleteSHA256: checkpointDeletedDigest(f.result)}
			if len(proof.Owners) != 1 || proof.Owners[0] != expected {
				t.Fatal("checkpoint proof must bind the full cleanup file and the resumed stop status")
			}

		})
	}
}

func TestTeardownStoppedCheckpointRequiresMatchingStop(t *testing.T) {
	for _, variant := range []string{"stopped", "no-shutdown", "changed-runtime"} {
		t.Run(variant, func(t *testing.T) {
			f := newRebootCheckpointDeletedCP(t, variant, nil)
			tx, err := f.db.BeginTx(f.ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			owner := hostruntime.RecoveryOwnerClaim{OwnerOperationID: f.start.OperationID, ProjectID: execProject, MachineID: f.machine}
			if err = teardownCheckpointDeletion(f.ctx, tx, owner, f.start.NodeID, f.start.NodeGeneration); err != ErrConflict {
				t.Fatal("accepted inconsistent checkpoint stop", err)
			}
		})
	}
}

func TestTeardownStoppedCheckpointCorruption(t *testing.T) {
	f := newRebootCheckpointDeletedCP(t, "stop-completed", nil)
	owner := hostruntime.RecoveryOwnerClaim{OwnerOperationID: f.start.OperationID, ProjectID: execProject, MachineID: f.machine}
	for name, query := range map[string]string{
		"stop request digest": `UPDATE operations SET request_sha256=decode(repeat('00',32),'hex')
 WHERE id IN (SELECT operation_id FROM machine_stops WHERE machine_id=$1)`,
		"stop request extra field": `UPDATE operations SET desired_state=desired_state || '{"extra":true}'::jsonb
 WHERE id IN (SELECT operation_id FROM machine_stops WHERE machine_id=$1)`,
		"stop operation after request": `UPDATE operations o SET created_at=s.requested_at+interval '1 microsecond'
 FROM machine_stops s WHERE s.operation_id=o.id AND s.machine_id=$1`,
		"stop requested after applied observation": `UPDATE machine_stops s SET requested_at=v.received_at+interval '1 microsecond'
 FROM machine_runtime_observations v JOIN machines m ON m.id=v.machine_id AND v.applied_revision=m.observed_revision-1
 WHERE s.machine_id=$1 AND s.machine_id=m.id AND s.create_operation_id=v.operation_id`,
		"stop hash":        `UPDATE machine_stops SET receipt_sha256=decode(repeat('00',32),'hex') WHERE machine_id=$1`,
		"stop observation": `UPDATE machine_runtime_observations SET request_sha256=decode(repeat('00',32),'hex') WHERE machine_id=$1 AND report->'status'->>'state'='stopped'`,
		"attempt":          `DELETE FROM checkpoint_resume_attempts WHERE machine_id=$1`,
		"resume receipt":   `UPDATE operations SET observed_state='{}' WHERE id IN (SELECT resume_operation_id FROM machine_checkpoints WHERE machine_id=$1)`,
		"suspend target":   `UPDATE machine_checkpoints SET source_operation_id=resume_operation_id WHERE machine_id=$1`,
		"head ack":         `UPDATE machine_command_receipts SET command_sha256=repeat('0',64) WHERE operation_id IN (SELECT resume_operation_id FROM machine_checkpoints WHERE machine_id=$1)`,
		"source ack":       `UPDATE machine_command_receipts SET command_sha256=repeat('0',64) WHERE operation_id IN (SELECT source_operation_id FROM machine_checkpoints WHERE machine_id=$1)`,
		"hold":             `DELETE FROM machine_checkpoint_reservations WHERE checkpoint_id IN (SELECT id FROM machine_checkpoints WHERE machine_id=$1)`,
		"cleanup":          `UPDATE operations SET observed_state='{}' WHERE id IN (SELECT cleanup_operation_id FROM machine_checkpoints WHERE machine_id=$1)`,
	} {
		t.Run(name, func(t *testing.T) {
			tx, err := f.db.BeginTx(f.ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			if _, err = tx.ExecContext(f.ctx, "SET LOCAL session_replication_role=replica"); err != nil {
				t.Fatal(err)
			}
			result, err := tx.ExecContext(f.ctx, query, f.machine)
			if err != nil {
				t.Fatal(err)
			}
			if n, err := result.RowsAffected(); n != 1 || err != nil {
				t.Fatal(n, err)
			}
			if err = teardownCheckpointDeletion(f.ctx, tx, owner, f.start.NodeID, f.start.NodeGeneration); err == nil {
				t.Fatal("accepted altered checkpoint history")
			}
		})
	}
}
