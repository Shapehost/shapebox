//go:build integration

package machines

import (
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

func TestTeardownSnapshotRestores(t *testing.T) {
	s, db, ctx, cert, source := snapshotFixture(t, true, true)
	snap := snapshotReady(t, s, ctx, cert, source, "pair")
	var want []hostruntime.RecoveryRestoreBinding
	for _, key := range []string{"fork-a", "fork-b"} {
		if _, _, err := s.RestoreSnapshot(ctx, "operator", "project", snap.ID, key); err != nil {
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
		d, _, err := s.Delete(ctx, "operator", "project", c.MachineID, "delete-"+key)
		if err != nil {
			t.Fatal(err)
		}
		var raw []byte
		if err = db.QueryRowContext(ctx, `SELECT report FROM machine_runtime_observations WHERE machine_id=$1 AND applied_revision=(SELECT observed_revision FROM machines WHERE id=$1)`, c.MachineID).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		var prior RuntimeObservation
		if err = json.Unmarshal(raw, &prior); err != nil {
			t.Fatal(err)
		}
		if _, _, err = s.CompleteDelete(ctx, cert, deleteReceipt(*c, d, prior)); err != nil {
			t.Fatal(err)
		}
		spec, err := c.SnapshotRestoreSpec()
		if err != nil {
			t.Fatal(err)
		}
		want = append(want, hostruntime.RecoveryRestoreBinding{OperationID: c.OperationID, CommandSHA256: c.SHA256(), SnapshotID: snap.ID, ManifestSHA256: snap.ManifestSHA256, SpecSHA256: spec.SHA256()})
	}
	slices.SortFunc(want, func(a, b hostruntime.RecoveryRestoreBinding) int {
		return strings.Compare(a.OperationID, b.OperationID)
	})
	d, _, err := s.DeleteSnapshot(ctx, "operator", "project", snap.ID, "delete-pair")
	if err != nil {
		t.Fatal(err)
	}
	deleted := hostruntime.SnapshotResult{Version: 1, OperationID: d.OperationID, CommandSHA256: d.CommandSHA256, SnapshotID: snap.ID, State: "deleted", Manifest: snap.Manifest, ManifestSHA256: snap.ManifestSHA256}
	if _, _, err = s.CompleteSnapshot(ctx, cert, deleted); err != nil {
		t.Fatal(err)
	}

	read := func(t *testing.T) {
		t.Helper()
		tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		got, err := teardownSnapshotRestores(ctx, tx, source, *snap.Manifest)
		if err != nil || !slices.Equal(got, want) {
			t.Fatalf("bindings %v, want %v, error %v", got, want, err)
		}
	}
	read(t)
	for name, query := range map[string]string{
		"missing reference":            `DELETE FROM snapshot_restore_references WHERE operation_id=$1`,
		"live reference":               `UPDATE snapshot_restore_references SET released_at=NULL WHERE operation_id=$1`,
		"wrong release time":           `UPDATE snapshot_restore_references SET released_at=released_at+interval '1 second' WHERE operation_id=$1`,
		"wrong successful observation": `UPDATE operations SET observed_state='{}' WHERE id=$1`,
		"wrong release report digest":  `UPDATE machine_runtime_observations SET request_sha256=decode(repeat('0',64),'hex') WHERE operation_id=$1 AND received_at=(SELECT released_at FROM snapshot_restore_references WHERE operation_id=$1)`,
		"wrong target":                 `UPDATE operations SET desired_state='{}' WHERE id=$1`,
		"wrong project":                `UPDATE operations SET project_id='foreign-project' WHERE id=$1`,
		"wrong request digest":         `UPDATE operations SET request_sha256=decode(repeat('0',64),'hex') WHERE id=$1`,
		"foreign acknowledgment":       `UPDATE machine_command_receipts SET node_id='foreign-node' WHERE operation_id=$1`,
		"missing acknowledgment":       `DELETE FROM machine_command_receipts WHERE operation_id=$1`,
		"wrong command digest":         `UPDATE machine_command_receipts SET command_sha256=repeat('0',64) WHERE operation_id=$1`,
		"invalid command":              `UPDATE outbox_events SET payload=payload-'restore_identity' WHERE operation_id=$1 AND event_type='operation.requested'`,
		"wrong generation":             `UPDATE machine_incarnations SET node_generation_sha256=repeat('0',64) WHERE operation_id=$1`,
		"missing reservation":          `DELETE FROM machine_reservations WHERE machine_id=(SELECT machine_id FROM machine_incarnations WHERE operation_id=$1)`,
	} {
		t.Run(name, func(t *testing.T) {
			tx, err := db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			if name == "foreign acknowledgment" {
				if _, err = tx.ExecContext(ctx, "SET LOCAL session_replication_role=replica"); err != nil {
					t.Fatal(err)
				}
			}
			// Break the second fork. No prefix of an incomplete result may escape.
			if _, err = tx.ExecContext(ctx, query, want[1].OperationID); err != nil {
				t.Fatal(err)
			}
			got, err := teardownSnapshotRestores(ctx, tx, source, *snap.Manifest)
			if !errors.Is(err, ErrConflict) || got != nil {
				t.Fatalf("bindings %v, error %v", got, err)
			}
		})
	}
	read(t)
}
