//go:build integration

package machines

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// Damage one independent record per transaction after proving that the
// unmodified history passes. Only the immutable attempt needs a trigger override.
func reviewTeardownHistory(t *testing.T, ctx context.Context, db *sql.DB, check func(*sql.Tx) error, cases map[string]string) {
	t.Helper()
	control, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	err = check(control)
	control.Rollback()
	if err != nil {
		t.Fatal("valid history refused", err)
	}
	for name, query := range cases {
		t.Run(name, func(t *testing.T) {
			tx, err := db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			result, err := tx.ExecContext(ctx, query)
			if err != nil {
				t.Fatal(err)
			}
			if n, err := result.RowsAffected(); n != 1 || err != nil {
				t.Fatal("expected one changed record", n, err)
			}
			if err := check(tx); !errors.Is(err, ErrConflict) {
				t.Fatal("expected teardown conflict, got", err)
			}
		})
	}
}

func TestTeardownReviewCheckpoint(t *testing.T) {
	f := newRebootCheckpointDeletedCP(t, "stop-completed", nil)
	owner := hostruntime.RecoveryOwnerClaim{OwnerOperationID: f.start.OperationID, ProjectID: execProject, MachineID: f.machine}
	reviewTeardownHistory(t, f.ctx, f.db, func(tx *sql.Tx) error {
		return teardownCheckpointDeletion(f.ctx, tx, owner, f.start.NodeID, f.start.NodeGeneration)
	}, map[string]string{
		"unreleased resume copy": `SET LOCAL session_replication_role=replica; UPDATE checkpoint_resume_attempts SET additional_disk_mib=1 WHERE additional_disk_mib=0`,
		"wrong stop report key":  `UPDATE machine_runtime_observations SET report_key=repeat('0',32) WHERE report->'status'->>'state'='stopped' AND operation_id IN (SELECT resume_operation_id FROM machine_checkpoints)`,
		"stop not applied":       `UPDATE machine_runtime_observations SET receipt=jsonb_set(receipt,'{applied}','false') WHERE report->'status'->>'state'='stopped' AND operation_id IN (SELECT resume_operation_id FROM machine_checkpoints)`,
		"wrong suspend target":   `UPDATE operations SET desired_state='{}' WHERE action='machine.suspend'`,
		"wrong resume target":    `UPDATE operations SET desired_state='{}' WHERE action='machine.resume'`,
		"wrong cleanup target":   `UPDATE operations SET desired_state='{}' WHERE action='machine.checkpoint.delete'`,
	})
}

func TestTeardownReviewSnapshotAndFork(t *testing.T) {
	s, db, ctx, cert, source := snapshotFixture(t, true, true)
	snap := snapshotReady(t, s, ctx, cert, source, "pair")
	if _, _, err := s.RestoreSnapshot(ctx, "operator", "project", snap.ID, "fork"); err != nil {
		t.Fatal(err)
	}
	c, err := s.NextCommand(ctx, cert)
	if err != nil || c == nil {
		t.Fatal("fork command", err)
	}
	if _, err = s.AckCommand(ctx, cert, c.OperationID, c.SHA256()); err != nil {
		t.Fatal(err)
	}
	snapshotStopFixture(t, s, ctx, cert, c, "operator", "project", true)
	for _, cmd := range []Command{source, *c} {
		var raw []byte
		if err = db.QueryRowContext(ctx, `SELECT report FROM machine_runtime_observations WHERE machine_id=$1 AND applied_revision=(SELECT observed_revision FROM machines WHERE id=$1)`, cmd.MachineID).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		var stopped RuntimeObservation
		if err = json.Unmarshal(raw, &stopped); err != nil {
			t.Fatal(err)
		}
		d, _, err := s.Delete(ctx, "operator", "project", cmd.MachineID, "delete-"+cmd.MachineID)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err = s.CompleteDelete(ctx, cert, deleteReceipt(cmd, d, stopped)); err != nil {
			t.Fatal(err)
		}
	}
	d, _, err := s.DeleteSnapshot(ctx, "operator", "project", snap.ID, "delete-pair")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = s.CompleteSnapshot(ctx, cert, hostruntime.SnapshotResult{Version: 1, OperationID: d.OperationID, CommandSHA256: d.CommandSHA256, SnapshotID: snap.ID, State: "deleted", Manifest: snap.Manifest, ManifestSHA256: snap.ManifestSHA256}); err != nil {
		t.Fatal(err)
	}
	var ready, deleted time.Time
	if err = db.QueryRowContext(ctx, `SELECT ready_at,deleted_at FROM disk_snapshots WHERE id=$1`, snap.ID).Scan(&ready, &deleted); err != nil {
		t.Fatal(err)
	}
	owner := hostruntime.RecoveryOwnerClaim{OwnerOperationID: source.OperationID, MachineID: source.MachineID, ProjectID: "project"}
	reviewTeardownHistory(t, ctx, db, func(tx *sql.Tx) error {
		evidence := teardownSnapshotEvidence{Binding: hostruntime.RecoverySnapshotBinding{SnapshotID: snap.ID, ProjectID: "project", SourceMachineID: source.MachineID, ManifestSHA256: snap.ManifestSHA256}, Capture: snap.Command}
		if err := teardownSnapshotOperations(ctx, tx, &evidence, ready, deleted); err != nil {
			return err
		}
		if _, err := teardownSnapshotRestores(ctx, tx, source, *snap.Manifest); err != nil {
			return err
		}
		return teardownOwnerDeletion(ctx, tx, owner, source.NodeID, source.NodeGeneration, 1, hostruntime.RecoveryRestoreBinding{})
	}, map[string]string{
		"early delete request":         `UPDATE snapshot_operations s SET requested_at=o.created_at-interval '1 microsecond' FROM operations o WHERE o.id=s.operation_id AND s.action='delete'`,
		"late capture request":         `UPDATE snapshot_operations SET requested_at=completed_at+interval '1 microsecond' WHERE action='create'`,
		"null deletion release flag":   `UPDATE snapshot_operations SET completion=jsonb_set(completion,'{disk_reservation_held}','null') WHERE action='delete'`,
		"fork release not applied":     `UPDATE machine_runtime_observations v SET receipt=jsonb_set(receipt,'{applied}','false') FROM snapshot_restore_references r WHERE v.operation_id=r.operation_id AND v.received_at=r.released_at AND v.receipt->>'applied'='true'`,
		"fork wrong receipt time":      `UPDATE machine_runtime_observations v SET receipt=jsonb_set(receipt,'{received_at}',to_jsonb(v.received_at+interval '1 second')) FROM snapshot_restore_references r WHERE v.operation_id=r.operation_id AND v.received_at=r.released_at`,
		"source wrong receipt machine": `UPDATE machine_runtime_observations v SET receipt=jsonb_set(receipt,'{machine_id}',to_jsonb(repeat('0',32))) FROM disk_snapshots d WHERE v.machine_id=d.source_machine_id AND v.report->'status'->>'state'='stopped'`,
		"source stop not applied":      `UPDATE machine_runtime_observations v SET receipt=jsonb_set(receipt,'{applied}','false') FROM disk_snapshots d WHERE v.machine_id=d.source_machine_id AND v.report->'status'->>'state'='stopped' AND v.receipt->>'applied'='true'`,
	})
}
