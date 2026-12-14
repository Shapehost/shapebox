//go:build integration

package machines

import (
	"errors"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

func TestSnapshotReceiptReplayAfterDeletion(t *testing.T) {
	s, db, ctx, cert, source := snapshotFixture(t, true, true)
	snap := snapshotReady(t, s, ctx, cert, source, "capture")
	deletion, _, err := s.DeleteSnapshot(ctx, "operator", "project", snap.ID, "delete")
	if err != nil {
		t.Fatal(err)
	}
	capture := hostruntime.SnapshotResult{Version: 1, OperationID: snap.CreateOperationID, SnapshotID: snap.ID, CommandSHA256: snap.Command.SHA256(), State: "ready", Manifest: snap.Manifest, ManifestSHA256: snap.ManifestSHA256}
	removed := hostruntime.SnapshotResult{Version: 1, OperationID: deletion.OperationID, SnapshotID: snap.ID, CommandSHA256: deletion.CommandSHA256, State: "deleted", Manifest: snap.Manifest, ManifestSHA256: snap.ManifestSHA256}
	if _, replay, err := s.CompleteSnapshot(ctx, cert, removed); err != nil || replay {
		t.Fatal("delete", err)
	}
	for _, result := range []hostruntime.SnapshotResult{capture, removed} {
		t.Run(result.State, func(t *testing.T) {
			prior, replay, err := s.CompleteSnapshot(ctx, cert, result)
			if err != nil || !replay || prior.DiskReservationHeld != (result.State == "ready") || prior.OperationID != result.OperationID {
				t.Fatal("historical replay", err)
			}
			var raw, receipt []byte
			if err := db.QueryRowContext(ctx, `SELECT result,completion FROM snapshot_operations WHERE operation_id=$1`, result.OperationID).Scan(&raw, &receipt); err != nil {
				t.Fatal(err)
			}
			for label, edit := range map[string]string{
				"missing flag":    `completion=completion-'disk_reservation_held'`,
				"null flag":       `completion=completion||'{"disk_reservation_held":null}'`,
				"wrong flag":      `completion=completion||jsonb_build_object('disk_reservation_held',action='delete')`,
				"other operation": `completion=completion||'{"operation_id":"other"}'`,
				"wrong time":      `completion=completion||'{"completed_at":"2020-01-01T00:00:00Z"}'`,
				"partial result":  `result=result-'manifest'`,
				"partial receipt": `completion='{}'`,
			} {
				t.Run(label, func(t *testing.T) {
					if _, err := db.ExecContext(ctx, "UPDATE snapshot_operations SET "+edit+" WHERE operation_id=$1", result.OperationID); err != nil {
						t.Fatal(err)
					}
					got, replayed, err := s.CompleteSnapshot(ctx, cert, result)
					if !errors.Is(err, ErrConflict) || replayed || got != (SnapshotCompletion{}) {
						t.Error("confirmed inconsistent history", err)
					}
					if _, err := db.ExecContext(ctx, `UPDATE snapshot_operations SET result=$2,completion=$3 WHERE operation_id=$1`, result.OperationID, string(raw), string(receipt)); err != nil {
						t.Fatal(err)
					}
					if got, replayed, err := s.CompleteSnapshot(ctx, cert, result); err != nil || !replayed || got != prior {
						t.Fatal("changed original receipt", err)
					}
				})
			}
		})
	}
	var stable bool
	if err := db.QueryRowContext(ctx, `SELECT d.state='deleted' AND d.deleted_at=q.released_at AND
 (SELECT count(*) FROM snapshot_operations WHERE snapshot_id=d.id AND completed_at IS NOT NULL)=2
 AND (SELECT count(*) FROM audit_events WHERE target_id=d.id AND action IN ('snapshot.create','snapshot.delete') AND outcome='succeeded')=2
 FROM disk_snapshots d JOIN snapshot_reservations q ON q.snapshot_id=d.id WHERE d.id=$1`, snap.ID).Scan(&stable); err != nil || !stable {
		t.Fatal("release or audit changed", err)
	}
}
