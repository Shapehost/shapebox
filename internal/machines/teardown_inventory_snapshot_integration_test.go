//go:build integration

package machines

import (
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/qualificationtest"
)

func TestTeardownSnapshotHistory(t *testing.T) {
	s, db, ctx, policy := admissionFixture(t)
	auditSigner(t, s)
	if err := s.ConfigureCapacity(ctx, "admin", "node-a", Capacity{VCPUs: 4, MemoryMiB: 4096, DiskMiB: 4096}); err != nil {
		t.Fatal(err)
	}
	// Qualify a real generation with the immutable restore gate installed.
	var manifest []byte
	if err := db.QueryRowContext(ctx, `UPDATE node_artifact_policies SET manifest=manifest||jsonb_build_object('initrd',repeat('9',64)) WHERE id=$1 RETURNING manifest`, policy).Scan(&manifest); err != nil {
		t.Fatal(err)
	}
	r := restartReceiptFixture(t)
	r.OperationID = strings.Repeat("c", 32)
	if err := json.Unmarshal(manifest, r.HostGeneration.Artifacts); err != nil {
		t.Fatal(err)
	}
	r.HostGeneration.HelperSHA256 = r.HostGeneration.Artifacts.Helper
	body, digest := sealRestartReceipt(t, &r)
	requalify(t, ctx, db, "node-a", qualificationtest.Requalification{ID: r.OperationID, Generation: "$2", Receipt: "$3::jsonb", ReceiptSHA256: "$4", Args: []any{r.GenerationSHA256, string(body), digest}})
	if _, err := db.ExecContext(ctx, `UPDATE nodes SET reported_generation=$1 WHERE id='node-a'`, r.GenerationSHA256); err != nil {
		t.Fatal(err)
	}
	template := admissionTemplate(t, s, ctx, policy)
	cert := deliveryCert(t, db, ctx, "node-a")
	if _, _, err := s.Create(ctx, "operator", "project", "source", template.ID); err != nil {
		t.Fatal(err)
	}
	c, err := s.NextCommand(ctx, cert)
	if err != nil || c == nil {
		t.Fatal(err)
	}
	start := *c
	if _, err = s.AckCommand(ctx, cert, start.OperationID, start.SHA256()); err != nil {
		t.Fatal(err)
	}
	snapshotStopFixture(t, s, ctx, cert, c, "operator", "project", true)
	read := func(wantConflict bool) []teardownSnapshotEvidence {
		t.Helper()
		tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		g, _, err := teardownQualification(ctx, tx, start.NodeID, start.NodeGeneration, r.OperationID)
		if err != nil {
			t.Fatal("qualification", err)
		}
		got, err := teardownSnapshotHistory(ctx, tx, start.NodeID, g)
		if wantConflict {
			if !errors.Is(err, ErrConflict) || got != nil {
				t.Fatalf("expected refusal, got %d records and %v", len(got), err)
			}
		} else if err != nil {
			t.Fatal(err)
		}
		return got
	}
	if len(read(false)) != 0 {
		t.Fatal("unexpected snapshots")
	}
	snap := snapshotReady(t, s, ctx, cert, start, "capture")
	second := snapshotReady(t, s, ctx, cert, start, "capture-2")
	// Persist real, subsequently released references from both consumers.
	if err := s.ConfigurePublicationQuota(ctx, "admin", "project", PublicationQuota{RemoteMiB: 2048, PendingLimit: 8}); err != nil {
		t.Fatal(err)
	}
	backend := PublicationBackend{ID: "lab-store", ConfigSHA256: strings.Repeat("a", 64), Scope: "local", Enabled: true}
	pub, _, err := s.CreatePublication(ctx, "operator", "project", snap.ID, "publish", backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = s.CancelPublication(ctx, "operator", "project", pub.ID, "cancel"); err != nil {
		t.Fatal(err)
	}
	if _, _, err = s.RestoreSnapshot(ctx, "operator", "project", snap.ID, "restore"); err != nil {
		t.Fatal(err)
	}
	fork, err := s.NextCommand(ctx, cert)
	if err != nil || fork == nil {
		t.Fatal("no fork", err)
	}
	if _, err = s.AckCommand(ctx, cert, fork.OperationID, fork.SHA256()); err != nil {
		t.Fatal(err)
	}
	if _, _, err = s.ObserveRuntime(ctx, cert, runtimeReport(*fork, "running", true)); err != nil {
		t.Fatal(err)
	}

	sourceDelete, _, err := s.Delete(ctx, "operator", "project", start.MachineID, "delete-source")
	if err != nil {
		t.Fatal(err)
	}
	var raw []byte
	if err = db.QueryRowContext(ctx, `SELECT report FROM machine_runtime_observations WHERE machine_id=$1 AND applied_revision=(SELECT observed_revision FROM machines WHERE id=$1)`, start.MachineID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var prior RuntimeObservation
	if err = json.Unmarshal(raw, &prior); err != nil {
		t.Fatal(err)
	}
	if _, _, err = s.CompleteDelete(ctx, cert, deleteReceipt(start, sourceDelete, prior)); err != nil {
		t.Fatal(err)
	}
	read(true)
	deletion, _, err := s.DeleteSnapshot(ctx, "operator", "project", snap.ID, "delete-pair")
	if err != nil {
		t.Fatal(err)
	}
	read(true)
	result := hostruntime.SnapshotResult{Version: 1, OperationID: deletion.OperationID, CommandSHA256: deletion.CommandSHA256, SnapshotID: snap.ID, State: "deleted", Manifest: snap.Manifest, ManifestSHA256: snap.ManifestSHA256}
	if _, _, err = s.CompleteSnapshot(ctx, cert, result); err != nil {
		t.Fatal(err)
	}
	read(true) // One deleted pair must never hide an outstanding capture.
	other, _, err := s.DeleteSnapshot(ctx, "operator", "project", second.ID, "delete-pair-2")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = s.CompleteSnapshot(ctx, cert, hostruntime.SnapshotResult{Version: 1, OperationID: other.OperationID, CommandSHA256: other.CommandSHA256, SnapshotID: second.ID, State: "deleted", Manifest: second.Manifest, ManifestSHA256: second.ManifestSHA256}); err != nil {
		t.Fatal(err)
	}
	got := read(false)
	if len(got) != 2 || got[0].Binding.SnapshotID >= got[1].Binding.SnapshotID {
		t.Fatal("missing or unordered snapshot history")
	}
	if got[0].Binding.SnapshotID != snap.ID {
		got[0], got[1] = got[1], got[0]
	}
	if got[1].Binding.SnapshotID != second.ID || got[0].Binding.SnapshotID != snap.ID || got[0].Binding.DiskMiB != 256 || got[0].Binding.State != "deleted" ||
		got[0].Capture.SHA256() != snap.Command.SHA256() || got[0].Delete.SHA256() != deletion.CommandSHA256 || got[0].Manifest.SHA256() != snap.ManifestSHA256 || got[0].Source.SHA256() != start.SHA256() {
		t.Fatal("incomplete source evidence")
	}

	for name, q := range map[string]string{
		"snapshot before capture admission":  `UPDATE disk_snapshots d SET created_at=o.created_at-interval '1 microsecond' FROM operations o WHERE o.id=d.create_operation_id AND d.id=(SELECT max(id) FROM disk_snapshots)`,
		"snapshot after capture request":     `UPDATE disk_snapshots d SET created_at=s.requested_at+interval '1 microsecond' FROM snapshot_operations s WHERE s.operation_id=d.create_operation_id AND d.id=(SELECT max(id) FROM disk_snapshots)`,
		"capture request before admission":   `UPDATE snapshot_operations s SET requested_at=o.created_at-interval '1 microsecond' FROM operations o WHERE o.id=s.operation_id AND s.action='create' AND s.snapshot_id=(SELECT max(id) FROM disk_snapshots)`,
		"delete request after completion":    `UPDATE snapshot_operations SET requested_at=completed_at+interval '1 microsecond' WHERE action='delete' AND snapshot_id=(SELECT max(id) FROM disk_snapshots)`,
		"last deletion missing release flag": `UPDATE snapshot_operations SET completion=completion-'disk_reservation_held' WHERE action='delete' AND snapshot_id=(SELECT max(id) FROM disk_snapshots)`,
		"source project":                     `UPDATE operations SET project_id='foreign-project' WHERE action='machine.create'`,
		"missing reservation":                `DELETE FROM snapshot_reservations`,
		"live reservation":                   `UPDATE snapshot_reservations SET released_at=NULL`,
		"wrong size":                         `UPDATE snapshot_reservations SET disk_mib=disk_mib+1`,
		"live transfer":                      `UPDATE snapshot_transfer_references SET released_at=NULL`,
		"live restore":                       `UPDATE snapshot_restore_references SET released_at=NULL`,
		"missing capture":                    `DELETE FROM snapshot_operations WHERE action='create'`,
		"missing deletion":                   `DELETE FROM snapshot_operations WHERE action='delete'`,
		"delete digest":                      `UPDATE snapshot_operations SET result_sha256=decode(repeat('00',32),'hex') WHERE action='delete'`,
		"capture completion":                 `UPDATE snapshot_operations SET completion=completion||'{"disk_reservation_held":false}' WHERE action='create'`,
		"foreign target":                     `UPDATE operations SET desired_state='{"target":"foreign"}' WHERE action='snapshot.delete'`,
		"manifest":                           `UPDATE disk_snapshots SET manifest_sha256=repeat('a',64)`,
		"unknown command field":              `UPDATE disk_snapshots SET command=command||'{"extra":true}'`,
		"foreign acknowledgment":             `UPDATE machine_command_receipts SET node_id='foreign-node' WHERE operation_id=(SELECT command->>'source_start_operation_id' FROM disk_snapshots LIMIT 1)`,
		"foreign stop":                       `UPDATE machine_stops SET node_id='foreign-node'`,
		"acknowledgment":                     `UPDATE machine_command_receipts SET command_sha256=repeat('f',64) WHERE operation_id=(SELECT command->>'source_start_operation_id' FROM disk_snapshots LIMIT 1)`,
		"stop before admission":              `UPDATE machine_stops s SET requested_at=o.created_at-interval '1 microsecond' FROM operations o WHERE s.operation_id=o.id`,
		"stop after observation":             `UPDATE machine_stops s SET requested_at=v.received_at+interval '1 microsecond' FROM machine_runtime_observations v WHERE s.create_operation_id=v.operation_id AND v.applied_revision IS NOT NULL AND v.report->'status'->>'state'='stopped'`,
		"stop after capture":                 `UPDATE machine_stops SET completed_at=statement_timestamp(),completion=jsonb_set(completion,'{completed_at}',to_jsonb(to_char(statement_timestamp() AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"')))`,
		"stop request digest":                `UPDATE operations SET request_sha256=decode(repeat('00',32),'hex') WHERE action='machine.stop'`,
		"stop completion":                    `UPDATE machine_stops SET completion=jsonb_set(completion,'{compute_released}','false')`,
		"stop observation digest":            `UPDATE machine_runtime_observations SET request_sha256=decode(repeat('00',32),'hex') WHERE report->'status'->>'state'='stopped'`,
		"stop observation receipt":           `UPDATE machine_runtime_observations SET receipt=jsonb_set(receipt,'{applied}','false') WHERE report->'status'->>'state'='stopped'`,
		"stop digest":                        `UPDATE machine_stops SET receipt_sha256=decode(repeat('00',32),'hex')`,
	} {
		t.Run(name, func(t *testing.T) {
			tx, err := db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			if name == "foreign acknowledgment" || name == "foreign stop" {
				if _, err = tx.ExecContext(ctx, "SET LOCAL session_replication_role=replica"); err != nil {
					t.Fatal(err)
				}
			}
			res, err := tx.ExecContext(ctx, q)
			if err != nil {
				t.Fatal(err)
			}
			if n, err := res.RowsAffected(); err != nil || n < 1 {
				t.Fatal("mutation did not affect any row", n, err)
			}
			g, _, err := teardownQualification(ctx, tx, start.NodeID, start.NodeGeneration, r.OperationID)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := teardownSnapshotHistory(ctx, tx, start.NodeID, g); !errors.Is(err, ErrConflict) || got != nil {
				t.Fatalf("accepted corrupted history, got %d records and %v", len(got), err)
			}
		})
	}
}
