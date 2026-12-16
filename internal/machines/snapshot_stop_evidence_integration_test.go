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
	// Shift both completion timestamps together to isolate the ordering check.
	const earlyCompletion = `UPDATE machine_stops s SET completed_at=v.received_at-interval '1 microsecond',
 completion=jsonb_set(s.completion,'{completed_at}',to_jsonb(to_char((v.received_at-interval '1 microsecond') AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"')))
 FROM machine_runtime_observations v JOIN machines m ON m.id=v.machine_id AND v.applied_revision=m.observed_revision
 WHERE s.machine_id=m.id AND s.create_operation_id=v.operation_id`
	for name, query := range map[string]string{
		"released source disks":  `UPDATE machine_reservations SET disk_released_at=clock_timestamp()`,
		"reduced source disk":    `UPDATE machine_reservations SET disk_mib=disk_mib-1`,
		"premature completion":   earlyCompletion,
		"late stop request":      `UPDATE machine_stops SET requested_at=completed_at+interval '1 microsecond'`,
		"late stop operation":    `UPDATE operations SET created_at=(SELECT requested_at+interval '1 microsecond' FROM machine_stops) WHERE action='machine.stop'`,
		"start acknowledgement":  `UPDATE machine_command_receipts SET command_sha256=repeat('0',64)`,
		"failed start":           `UPDATE operations SET status='failed' WHERE action='machine.create'`,
		"wrong start action":     `UPDATE operations SET action='machine.start' WHERE action='machine.create'`,
		"source generation":      `UPDATE machine_incarnations SET generation=generation+1`,
		"source node generation": `UPDATE machine_incarnations SET node_generation_sha256=repeat('0',64)`,
		"stop digest":            `UPDATE machine_stops SET receipt_sha256=decode(repeat('00',32),'hex')`,
		"stop command":           `UPDATE machine_stops SET command_sha256=repeat('0',64)`,
		"stop request digest":    `UPDATE operations SET request_sha256=decode(repeat('00',32),'hex') WHERE action='machine.stop'`,
		"stop target":            `UPDATE operations SET desired_state='{}' WHERE action='machine.stop'`,
		"operation result":       `UPDATE operations SET observed_state='{}' WHERE action='machine.stop'`,
		"disk evidence":          `UPDATE machine_stops SET runtime_receipt=jsonb_set(runtime_receipt,'{status,shutdown,data_filesystem,uuid}',to_jsonb(repeat('e',32)))`,
		"completion identity":    `UPDATE machine_stops SET completion=jsonb_set(completion,'{operation_id}',to_jsonb(create_operation_id))`,
		"completion time":        `UPDATE machine_stops SET completed_at=completed_at+interval '1 second'`,
		"compute release":        `UPDATE machine_stops SET completion=completion-'compute_released'`,
		"applied observation":    `UPDATE machine_runtime_observations SET report=report #- '{status,shutdown}' WHERE report->'status'->>'state'='stopped'`,
		"observation digest":     `UPDATE machine_runtime_observations SET request_sha256=decode(repeat('00',32),'hex') WHERE report->'status'->>'state'='stopped'`,
		"observation receipt":    `UPDATE machine_runtime_observations SET receipt=jsonb_set(receipt,'{applied}','false') WHERE report->'status'->>'state'='stopped'`,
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

func TestSnapshotHoldsSourceDiskChargeDuringCheck(t *testing.T) {
	_, db, ctx, _, c := snapshotFixture(t, false, true)
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	m, err := scanMachine(tx.QueryRowContext(ctx, `SELECT `+machineColumns+` FROM machines WHERE id=$1 FOR SHARE`, c.MachineID))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := snapshotStopped(ctx, tx, m, c); err != nil {
		t.Fatal(err)
	}
	// A second connection cannot take the lock needed to change the charge.
	const probe = `SELECT disk_mib FROM machine_reservations WHERE machine_id=$1 FOR NO KEY UPDATE NOWAIT`
	var charge int64
	var pg interface{ SQLState() string }
	if err := db.QueryRowContext(ctx, probe, c.MachineID).Scan(&charge); !errors.As(err, &pg) || pg.SQLState() != "55P03" {
		t.Fatalf("source reservation not locked: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, probe, c.MachineID).Scan(&charge); err != nil || charge != c.ReservedDiskMiB {
		t.Fatalf("unexpected source reservation after commit: %v", err)
	}
}

func TestSnapshotRechecksSourceDiskReservation(t *testing.T) {
	for name, query := range map[string]string{
		"released": `UPDATE machine_reservations SET disk_released_at=clock_timestamp() WHERE machine_id=(SELECT machine_id FROM machine_stops WHERE operation_id=$1)`,
		"changed":  `UPDATE machine_reservations SET disk_mib=disk_mib+1 WHERE machine_id=(SELECT machine_id FROM machine_stops WHERE operation_id=$1)`,
	} {
		t.Run(name, func(t *testing.T) { checkSnapshotEvidenceDrift(t, query) })
	}
}

func TestSnapshotRechecksStartBeforeDispatchAndCompletion(t *testing.T) {
	checkSnapshotEvidenceDrift(t, `UPDATE machine_command_receipts SET command_sha256=repeat('0',64) WHERE operation_id=(SELECT create_operation_id FROM machine_stops WHERE operation_id=$1)`)
}

func TestSnapshotRechecksStopBeforeDispatchAndCompletion(t *testing.T) {
	checkSnapshotEvidenceDrift(t, `UPDATE machine_stops SET receipt_sha256=decode(repeat('00',32),'hex') WHERE operation_id=$1`)
}

func checkSnapshotEvidenceDrift(t *testing.T, change string) {
	t.Helper()
	s, db, ctx, cert, c := snapshotFixture(t, false, true)
	snap, _, err := s.CreateSnapshot(ctx, "operator", "project", c.MachineID, "capture")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, change, snap.Command.StopOperationID); err != nil {
		t.Fatal(err)
	}
	if replay, ok, err := s.CreateSnapshot(ctx, "operator", "project", c.MachineID, "capture"); err != nil || !ok || replay.ID != snap.ID {
		t.Fatalf("lost prior admission: %v", err)
	}
	if next, err := s.NextSnapshot(ctx, cert); !errors.Is(err, ErrConflict) || next != nil {
		t.Errorf("dispatched after source evidence changed: %v", err)
	}
	if _, err := s.AuthorizeSnapshot(ctx, cert, snap.CreateOperationID, snap.Command.SHA256()); !errors.Is(err, ErrConflict) {
		t.Errorf("authorized after source evidence changed: %v", err)
	}
	m := hostruntime.SnapshotManifest{Version: 1, Command: snap.Command, Consistency: "offline", Durability: "local_ready", Root: hostruntime.SnapshotDisk{Bytes: 128 << 20, SHA256: strings.Repeat("a", 64)}, Data: hostruntime.SnapshotDisk{Bytes: 128 << 20, SHA256: strings.Repeat("b", 64)}, CreatedAt: snap.Command.IssuedAt.Add(time.Millisecond)}
	result := hostruntime.SnapshotResult{Version: 1, OperationID: snap.CreateOperationID, CommandSHA256: snap.Command.SHA256(), SnapshotID: snap.ID, State: "ready", Manifest: &m, ManifestSHA256: m.SHA256()}
	if _, _, err := s.CompleteSnapshot(ctx, cert, result); !errors.Is(err, ErrConflict) {
		t.Errorf("completed after source evidence changed: %v", err)
	}
	var pending bool
	if err := db.QueryRowContext(ctx, `SELECT s.state='capturing' AND s.manifest IS NULL AND r.released_at IS NULL AND o.completed_at IS NULL FROM disk_snapshots s JOIN snapshot_reservations r ON r.snapshot_id=s.id JOIN snapshot_operations o ON o.operation_id=s.create_operation_id WHERE s.id=$1`, snap.ID).Scan(&pending); err != nil || !pending {
		t.Fatalf("pending capture or reservation lost: %v", err)
	}
}
