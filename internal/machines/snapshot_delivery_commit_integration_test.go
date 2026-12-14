//go:build integration

package machines

import (
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
)

func TestSnapshotAdmissionCommitConfirmation(t *testing.T) {
	for _, action := range []string{"create", "delete"} {
		t.Run(action, func(t *testing.T) {
			s, db, ctx, cert, source := snapshotFixture(t, false, true)
			var ready Snapshot
			if action == "delete" {
				ready = snapshotReady(t, s, ctx, cert, source, "capture")
			}
			initial := auditCount(t, ctx, db)
			check := func(committed bool) {
				t.Helper()
				var pending, charges, audits int
				var state string
				err := db.QueryRowContext(ctx, `SELECT
     (SELECT count(*) FROM snapshot_operations WHERE completed_at IS NULL),
     (SELECT count(*) FROM snapshot_reservations WHERE released_at IS NULL AND disk_mib=256),
     (SELECT count(*) FROM audit_events),
     COALESCE((SELECT state FROM disk_snapshots WHERE source_machine_id=$1),'')`, source.MachineID).Scan(&pending, &charges, &audits, &state)
				wantPending, wantCharges, wantState := 0, 0, ""
				if action == "delete" {
					wantCharges, wantState = 1, "ready"
				}
				if committed {
					wantPending, wantCharges, wantState = 1, 1, "capturing"
					if action == "delete" {
						wantState = "deleting"
					}
				}
				if err != nil || pending != wantPending || charges != wantCharges || audits != initial+wantPending || state != wantState {
					t.Fatalf("committed=%v pending=%d charges=%d audits=%d state=%q: %v", committed, pending, charges, audits, state, err)
				}
			}
			var id, hash string
			if action == "create" {
				got := snapshotCommitSequence(t, ctx, s, func(store *Store) (Snapshot, bool, error) {
					return store.CreateSnapshot(ctx, "operator", "project", source.MachineID, "admit")
				}, check)
				id, hash = got.CreateOperationID, got.Command.SHA256()
			} else {
				got := snapshotCommitSequence(t, ctx, s, func(store *Store) (SnapshotOperation, bool, error) {
					return store.DeleteSnapshot(ctx, "operator", "project", ready.ID, "admit")
				}, check)
				id, hash = got.OperationID, got.CommandSHA256
			}
			next, err := s.NextSnapshot(ctx, cert)
			if err != nil || next == nil || next.OperationID != id || next.CommandSHA256 != hash || next.Action != action {
				t.Fatal("confirmed replay did not match pending command", err)
			}
		})
	}
}

func TestSnapshotDeliveryCommitConfirmation(t *testing.T) {
	for _, action := range []string{"create", "delete"} {
		t.Run(action, func(t *testing.T) {
			s, _, ctx, cert, source := snapshotFixture(t, false, true)
			scope := executiongrant.SnapshotCreateScope
			if action == "create" {
				if _, _, err := s.CreateSnapshot(ctx, "operator", "project", source.MachineID, "capture"); err != nil {
					t.Fatal(err)
				}
			} else {
				scope = executiongrant.SnapshotDeleteScope
				snap := snapshotReady(t, s, ctx, cert, source, "capture")
				if _, _, err := s.DeleteSnapshot(ctx, "operator", "project", snap.ID, "delete"); err != nil {
					t.Fatal(err)
				}
			}
			next, err := s.NextSnapshot(ctx, cert)
			if err != nil || next == nil || next.Action != action {
				t.Fatal("missing operation", err)
			}
			for _, commit := range []bool{false, true} {
				fault := unconfirmedRelease(t, ctx, s, commit)
				if cmd, err := fault.NextSnapshot(ctx, cert); !errors.Is(err, errReleaseCommit) || cmd != nil {
					t.Errorf("commit=%t exposed command=%t: %v", commit, cmd != nil, err)
				}
				if auth, err := fault.AuthorizeSnapshot(ctx, cert, next.OperationID, next.CommandSHA256); !errors.Is(err, errReleaseCommit) || !reflect.ValueOf(auth).IsZero() {
					t.Errorf("commit=%t returned unconfirmed authorization: %v", commit, err)
				}
			}
			again, err := s.NextSnapshot(ctx, cert)
			if err != nil || !reflect.DeepEqual(next, again) {
				t.Fatal("command changed on retry", err)
			}
			auth, err := s.AuthorizeSnapshot(ctx, cert, next.OperationID, next.CommandSHA256)
			if err != nil {
				t.Fatal(err)
			}
			if err = executiongrant.VerifySnapshotFor(s.signer.PublicKey(), auth.Grant, scope, next.CommandSHA256, next.NodeID, next.Command.SourceNodeGenerationSHA256, next.OperationID, time.Now()); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestSnapshotReadbackCommitConfirmation(t *testing.T) {
	s, _, ctx, _, snap, backend := publicationFixture(t)
	for _, commit := range []bool{false, true} {
		fault := unconfirmedRelease(t, ctx, s, commit)
		if got, err := fault.GetSnapshot(ctx, "operator", "project", snap.ID); !errors.Is(err, errReleaseCommit) || !reflect.ValueOf(got).IsZero() {
			t.Errorf("commit=%t snapshot remained visible: %v", commit, err)
		}
		if got, err := fault.ListSnapshots(ctx, "operator", "project"); !errors.Is(err, errReleaseCommit) || got != nil {
			t.Errorf("commit=%t list remained visible: %v", commit, err)
		}
		if got, err := fault.SnapshotRecovery(ctx, "operator", "project", backend); !errors.Is(err, errReleaseCommit) || !reflect.ValueOf(got).IsZero() {
			t.Errorf("commit=%t recovery remained visible: %v", commit, err)
		}
	}
	if got, err := s.GetSnapshot(ctx, "operator", "project", snap.ID); err != nil || got.ManifestSHA256 != snap.ManifestSHA256 {
		t.Fatal("readback changed", err)
	}
}

func TestSnapshotRecoveryInterruptedRead(t *testing.T) {
	s, db, ctx, _, snap, backend := publicationFixture(t)
	// Interrupt the second query after snapshot actions have been computed.
	if _, err := db.ExecContext(ctx, "ALTER TABLE snapshot_publications RENAME TO unavailable_publications"); err != nil {
		t.Fatal(err)
	}
	if got, err := s.SnapshotRecovery(ctx, "operator", "project", backend); err == nil || !reflect.ValueOf(got).IsZero() {
		t.Errorf("interrupted read exposed %d snapshots: %v", len(got.Snapshots), err)
	}
	if _, err := db.ExecContext(ctx, "ALTER TABLE unavailable_publications RENAME TO snapshot_publications"); err != nil {
		t.Fatal(err)
	}
	got, err := s.SnapshotRecovery(ctx, "operator", "project", backend)
	if err != nil || len(got.Snapshots) != 1 || got.Snapshots[0].Snapshot.ID != snap.ID || !got.Snapshots[0].Actions["delete"].Eligible {
		t.Fatal("snapshot recovery did not resume", err)
	}
}
