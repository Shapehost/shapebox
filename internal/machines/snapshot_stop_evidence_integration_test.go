//go:build integration

package machines

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

func TestSnapshotRequiresConsistentStopEvidence(t *testing.T) {
	for name, query := range map[string]string{
		"stop digest":         `UPDATE machine_stops SET receipt_sha256=decode(repeat('00',32),'hex')`,
		"stop command":        `UPDATE machine_stops SET command_sha256=repeat('0',64)`,
		"stop request digest": `UPDATE operations SET request_sha256=decode(repeat('00',32),'hex') WHERE action='machine.stop'`,
		"stop target":         `UPDATE operations SET desired_state='{}' WHERE action='machine.stop'`,
		"operation result":    `UPDATE operations SET observed_state='{}' WHERE action='machine.stop'`,
		"disk evidence":       `UPDATE machine_stops SET runtime_receipt=jsonb_set(runtime_receipt,'{status,shutdown,data_filesystem,uuid}',to_jsonb(repeat('e',32)))`,
		"completion identity": `UPDATE machine_stops SET completion=jsonb_set(completion,'{operation_id}',to_jsonb(create_operation_id))`,
		"completion time":     `UPDATE machine_stops SET completed_at=completed_at+interval '1 second'`,
		"compute release":     `UPDATE machine_stops SET completion=completion-'compute_released'`,
		"applied observation": `UPDATE machine_runtime_observations SET report=report #- '{status,shutdown}' WHERE report->'status'->>'state'='stopped'`,
		"observation digest":  `UPDATE machine_runtime_observations SET request_sha256=decode(repeat('00',32),'hex') WHERE report->'status'->>'state'='stopped'`,
		"observation receipt": `UPDATE machine_runtime_observations SET receipt=jsonb_set(receipt,'{applied}','false') WHERE report->'status'->>'state'='stopped'`,
	} {
		t.Run(name, func(t *testing.T) {
			s, db, ctx, _, c := snapshotFixture(t, false, true)
			result, err := db.ExecContext(ctx, query)
			if err != nil {
				t.Fatal(err)
			}
			if n, err := result.RowsAffected(); err != nil || n != 1 {
				t.Fatalf("expected one changed row, got %d: %v", n, err)
			}
			if got, replayed, err := s.CreateSnapshot(ctx, "operator", "project", c.MachineID, "fresh"); !errors.Is(err, ErrConflict) || replayed || got.ID != "" {
				t.Fatalf("inconsistent stop was admitted: %v", err)
			}
			var empty bool
			if err := db.QueryRowContext(ctx, `SELECT NOT EXISTS(SELECT FROM operations WHERE action='snapshot.create') AND NOT EXISTS(SELECT FROM disk_snapshots) AND NOT EXISTS(SELECT FROM snapshot_reservations) AND NOT EXISTS(SELECT FROM snapshot_operations)`).Scan(&empty); err != nil || !empty {
				t.Fatalf("capture left work or charges: %v", err)
			}
		})
	}
}

func TestSnapshotRechecksStopBeforeDispatchAndCompletion(t *testing.T) {
	s, db, ctx, cert, c := snapshotFixture(t, false, true)
	snap, _, err := s.CreateSnapshot(ctx, "operator", "project", c.MachineID, "capture")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE machine_stops SET receipt_sha256=decode(repeat('00',32),'hex') WHERE operation_id=$1`, snap.Command.StopOperationID); err != nil {
		t.Fatal(err)
	}
	if replay, ok, err := s.CreateSnapshot(ctx, "operator", "project", c.MachineID, "capture"); err != nil || !ok || replay.ID != snap.ID {
		t.Fatalf("lost prior admission: %v", err)
	}
	if next, err := s.NextSnapshot(ctx, cert); !errors.Is(err, ErrConflict) || next != nil {
		t.Errorf("dispatched after stop changed: %v", err)
	}
	if _, err := s.AuthorizeSnapshot(ctx, cert, snap.CreateOperationID, snap.Command.SHA256()); !errors.Is(err, ErrConflict) {
		t.Errorf("authorized after stop changed: %v", err)
	}
	m := hostruntime.SnapshotManifest{Version: 1, Command: snap.Command, Consistency: "offline", Durability: "local_ready", Root: hostruntime.SnapshotDisk{Bytes: 128 << 20, SHA256: strings.Repeat("a", 64)}, Data: hostruntime.SnapshotDisk{Bytes: 128 << 20, SHA256: strings.Repeat("b", 64)}, CreatedAt: snap.Command.IssuedAt.Add(time.Millisecond)}
	result := hostruntime.SnapshotResult{Version: 1, OperationID: snap.CreateOperationID, CommandSHA256: snap.Command.SHA256(), SnapshotID: snap.ID, State: "ready", Manifest: &m, ManifestSHA256: m.SHA256()}
	if _, _, err := s.CompleteSnapshot(ctx, cert, result); !errors.Is(err, ErrConflict) {
		t.Errorf("completed after stop changed: %v", err)
	}
	var pending bool
	if err := db.QueryRowContext(ctx, `SELECT s.state='capturing' AND s.manifest IS NULL AND r.released_at IS NULL AND o.completed_at IS NULL FROM disk_snapshots s JOIN snapshot_reservations r ON r.snapshot_id=s.id JOIN snapshot_operations o ON o.operation_id=s.create_operation_id WHERE s.id=$1`, snap.ID).Scan(&pending); err != nil || !pending {
		t.Fatalf("pending capture or reservation lost: %v", err)
	}
}
