//go:build integration

package machines

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestSnapshotBackingRequired(t *testing.T) {
	for _, damage := range []string{"missing charge", "released charge", "wrong charge", "missing receipt", "replaced manifest"} {
		t.Run(damage, func(t *testing.T) {
			s, db, ctx, cert, c := snapshotFixture(t, true, true)
			snap := snapshotReady(t, s, ctx, cert, c, "source")
			if err := s.ConfigurePublicationQuota(ctx, "admin", "project", PublicationQuota{RemoteMiB: 2048, PendingLimit: 8}); err != nil {
				t.Fatal(err)
			}
			backend := PublicationBackend{ID: "lab-store", ConfigSHA256: strings.Repeat("a", 64), Scope: "local", Enabled: true}
			query := map[string]string{
				"missing charge":    "DELETE FROM snapshot_reservations WHERE snapshot_id=$1",
				"released charge":   "UPDATE snapshot_reservations SET released_at=clock_timestamp() WHERE snapshot_id=$1",
				"wrong charge":      "UPDATE snapshot_reservations SET disk_mib=disk_mib-1 WHERE snapshot_id=$1",
				"missing receipt":   "DELETE FROM snapshot_operations WHERE snapshot_id=$1",
				"replaced manifest": "UPDATE disk_snapshots SET manifest=$2,manifest_sha256=$3 WHERE id=$1",
			}[damage]
			args := []any{snap.ID}
			if damage == "replaced manifest" {
				changed := *snap.Manifest
				changed.Data.SHA256 = strings.Repeat("d", 64)
				raw, err := json.Marshal(changed)
				if err != nil || !changed.Valid() || changed.SHA256() == snap.ManifestSHA256 {
					t.Fatal("invalid replacement", err)
				}
				args = append(args, string(raw), changed.SHA256())
			}
			res, err := db.ExecContext(ctx, query, args...)
			if err != nil {
				t.Fatal(err)
			}
			if n, err := res.RowsAffected(); n != 1 || err != nil {
				t.Fatal("fixture", n, err)
			}
			view, err := s.SnapshotRecovery(ctx, "operator", "project", backend)
			if err != nil || len(view.Snapshots) != 1 {
				t.Error("catalog unavailable", err)
			} else {
				item := view.Snapshots[0]
				if item.LocalAvailable || item.Actions["restore"].Eligible || item.Actions["publish"].Eligible || item.Actions["delete"].Eligible {
					t.Error("catalog allowed inconsistent snapshot", item.Actions)
				}
			}
			if m, replay, err := s.RestoreSnapshot(ctx, "operator", "project", snap.ID, "blocked-restore"); !errors.Is(err, ErrConflict) || m.ID != "" || replay {
				t.Error("restore admitted", m.ID, err)
			}
			if p, replay, err := s.CreatePublication(ctx, "operator", "project", snap.ID, "blocked-export", backend); !errors.Is(err, ErrConflict) || p.ID != "" || replay {
				t.Error("publication admitted", p.ID, err)
			}
			if d, replay, err := s.DeleteSnapshot(ctx, "operator", "project", snap.ID, "blocked-delete"); !errors.Is(err, ErrConflict) || d.OperationID != "" || replay {
				t.Error("delete admitted", d.OperationID, err)
			}
			var untouched bool
			if err := db.QueryRowContext(ctx, `SELECT state='ready'
 AND NOT EXISTS(SELECT FROM operations WHERE idempotency_key LIKE 'blocked-%')
 AND NOT EXISTS(SELECT FROM snapshot_restore_references WHERE snapshot_id=$1)
 AND NOT EXISTS(SELECT FROM snapshot_transfer_references WHERE snapshot_id=$1)
 AND NOT EXISTS(SELECT FROM snapshot_publication_reservations)
 AND (SELECT count(*) FROM machines)=1 FROM disk_snapshots WHERE id=$1`, snap.ID).Scan(&untouched); err != nil || !untouched {
				t.Error("new admission side effects", err)
			}
		})
	}
}

func TestSnapshotDeleteRechecksBacking(t *testing.T) {
	s, db, ctx, cert, c := snapshotFixture(t, true, true)
	snap := snapshotReady(t, s, ctx, cert, c, "source")
	op, _, err := s.DeleteSnapshot(ctx, "operator", "project", snap.ID, "delete")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, "DELETE FROM snapshot_reservations WHERE snapshot_id=$1", snap.ID); err != nil {
		t.Fatal(err)
	}
	if next, err := s.NextSnapshot(ctx, cert); !errors.Is(err, ErrConflict) || next != nil {
		t.Error("delivered without charge", err)
	}
	if _, err := s.AuthorizeSnapshot(ctx, cert, op.OperationID, op.CommandSHA256); !errors.Is(err, ErrConflict) {
		t.Error("authorized without charge", err)
	}
}

func TestSnapshotBackingLostAfterAdmission(t *testing.T) {
	s, db, ctx, cert, c := snapshotFixture(t, true, true)
	snap := snapshotReady(t, s, ctx, cert, c, "source")
	if err := s.ConfigurePublicationQuota(ctx, "admin", "project", PublicationQuota{RemoteMiB: 2048, PendingLimit: 8}); err != nil {
		t.Fatal(err)
	}
	backend := PublicationBackend{ID: "lab-store", ConfigSHA256: strings.Repeat("a", 64), Scope: "local", Enabled: true}
	fork, _, err := s.RestoreSnapshot(ctx, "operator", "project", snap.ID, "fork")
	if err != nil {
		t.Fatal(err)
	}
	pub, _, err := s.CreatePublication(ctx, "operator", "project", snap.ID, "publish", backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.ExecContext(ctx, "DELETE FROM snapshot_reservations WHERE snapshot_id=$1", snap.ID); err != nil {
		t.Fatal(err)
	}
	if cmd, err := s.NextCommand(ctx, cert); cmd != nil || !errors.Is(err, ErrConflict) {
		t.Error("delivered restore", err)
	}
	if cmd, err := s.NextPublication(ctx, cert, backend); cmd != nil || err != nil {
		t.Error("delivered publication", err)
	}
	if got, replayed, err := s.RestoreSnapshot(ctx, "operator", "project", snap.ID, "fork"); err != nil || !replayed || got.ID != fork.ID {
		t.Error("historical fork replay", err)
	}
	if got, replayed, err := s.CreatePublication(ctx, "operator", "project", snap.ID, "publish", backend); err != nil || !replayed || got.ID != pub.ID {
		t.Error("historical publication replay", err)
	}
	view, err := s.SnapshotRecovery(ctx, "operator", "project", backend)
	if err != nil || len(view.Snapshots) != 1 || len(view.Publications) != 1 {
		t.Fatal("missing recovery", err)
	}
	item := view.Snapshots[0]
	if item.LocalAvailable || item.TransferReferences != 1 || item.RestoreReferences != 1 || item.LocalReservedMiB != 0 || view.Publications[0].Publication.DispatchStartedAt != nil {
		t.Fatal("lost evidence or dispatched without backing")
	}
}

func TestSnapshotBackingIndependentPublication(t *testing.T) {
	s, db, ctx, _, snap, p, backend := publicationRestoreFixture(t)
	if _, err := db.ExecContext(ctx, "DELETE FROM snapshot_reservations WHERE snapshot_id=$1", snap.ID); err != nil {
		t.Fatal(err)
	}
	view, err := s.SnapshotRecovery(ctx, "operator", "project", backend)
	if err != nil || len(view.Snapshots) != 1 || len(view.Publications) != 1 || view.Snapshots[0].LocalAvailable || !view.Publications[0].Actions["restore"].Eligible {
		t.Fatal("publication hidden", err)
	}
	if m, replay, err := s.RestorePublication(ctx, "operator", "project", p.ID, "remote", backend); err != nil || replay || m.ID == "" {
		t.Fatal("remote restore admission", err)
	}
}

func TestSnapshotBackingCaptureDispatch(t *testing.T) {
	s, db, ctx, cert, c := snapshotFixture(t, true, true)
	snap, _, err := s.CreateSnapshot(ctx, "operator", "project", c.MachineID, "capture")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.ExecContext(ctx, "UPDATE snapshot_reservations SET disk_mib=disk_mib-1 WHERE snapshot_id=$1", snap.ID); err != nil {
		t.Fatal(err)
	}
	if next, err := s.NextSnapshot(ctx, cert); !errors.Is(err, ErrConflict) || next != nil {
		t.Error("delivered without exact charge", err)
	}
	if _, err := s.AuthorizeSnapshot(ctx, cert, snap.CreateOperationID, snap.Command.SHA256()); !errors.Is(err, ErrConflict) {
		t.Error("authorized without exact charge", err)
	}
}
