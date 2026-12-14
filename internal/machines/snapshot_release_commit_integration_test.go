//go:build integration

package machines

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// Roll back once, then lose the acknowledgement on the original write and
// on an exact replay. Only a confirmed retry may expose completion metadata.
func snapshotCommitSequence[T any](t *testing.T, ctx context.Context, s *Store, do func(*Store) (T, bool, error), check func(bool)) T {
	t.Helper()
	check(false)
	for _, commit := range []bool{false, true, true} {
		got, replay, err := do(unconfirmedRelease(t, ctx, s, commit))
		if !errors.Is(err, errReleaseCommit) || replay || !reflect.ValueOf(got).IsZero() {
			t.Fatalf("commit=%v result visible=%v replay=%v err=%v", commit, !reflect.ValueOf(got).IsZero(), replay, err)
		}
		check(commit)
	}
	got, replay, err := do(s)
	if err != nil || !replay || reflect.ValueOf(got).IsZero() {
		t.Fatal("confirmed replay", replay, err)
	}
	check(true)
	return got
}

func TestSnapshotDeleteCommitConfirmation(t *testing.T) {
	s, db, ctx, cert, snap, _ := publicationFixture(t)
	d, _, err := s.DeleteSnapshot(ctx, "operator", "project", snap.ID, "delete")
	if err != nil {
		t.Fatal(err)
	}
	result := hostruntime.SnapshotResult{Version: 1, OperationID: d.OperationID, CommandSHA256: d.CommandSHA256, SnapshotID: snap.ID, State: "deleted", Manifest: snap.Manifest, ManifestSHA256: snap.ManifestSHA256}
	got := snapshotCommitSequence(t, ctx, s, func(store *Store) (SnapshotCompletion, bool, error) {
		return store.CompleteSnapshot(ctx, cert, result)
	}, func(committed bool) {
		var released, deleted, recorded bool
		err := db.QueryRowContext(ctx, `SELECT r.released_at IS NOT NULL,d.state='deleted',o.completion IS NOT NULL
			FROM disk_snapshots d JOIN snapshot_reservations r ON d.id=r.snapshot_id JOIN snapshot_operations o ON o.snapshot_id=d.id
			WHERE d.id=$1 AND o.operation_id=$2`, snap.ID, d.OperationID).Scan(&released, &deleted, &recorded)
		if err != nil || released != committed || deleted != committed || recorded != committed {
			t.Fatal("snapshot reservation", committed, released, deleted, recorded, err)
		}
	})
	if got.State != "deleted" || got.DiskReservationHeld || got.OperationID != d.OperationID {
		t.Fatal("wrong receipt", got)
	}
}

func TestPublicationCollectionCommitConfirmation(t *testing.T) {
	s, db, ctx, cert, snap, pub, backend := publicationRestoreFixture(t)
	// Leave space for exactly one remote copy. The pending limit must
	// not be the reason an additional publication is refused.
	if err := s.ConfigurePublicationQuota(ctx, "admin", "project", PublicationQuota{RemoteMiB: pub.RemoteMiB, PendingLimit: 8}); err != nil {
		t.Fatal(err)
	}
	var replacement string
	checkAdmission := func(collected bool) {
		t.Helper()
		next, replay, err := s.CreatePublication(ctx, "operator", "project", snap.ID, "replacement", backend)
		if !collected {
			if !errors.Is(err, ErrQuotaExceeded) || replay || next.ID != "" {
				t.Fatal("remote capacity returned before committed collection", next.ID, replay, err)
			}
			return
		}
		if err != nil || next.ID == "" || next.ID == pub.ID || next.RemoteMiB != pub.RemoteMiB || replay != (replacement != "") || (replay && next.ID != replacement) {
			t.Fatal("replacement after committed collection", next.ID, replay, err)
		}
		replacement = next.ID
		if !remoteHeld(t, db, ctx, replacement) {
			t.Fatal("replacement lost its remote reservation")
		}
		if _, _, err := s.CreatePublication(ctx, "operator", "project", snap.ID, "overflow", backend); !errors.Is(err, ErrQuotaExceeded) {
			t.Fatal("collection credited remote capacity more than once", err)
		}
	}
	tomb, _, err := s.TombstonePublication(ctx, "operator", "project", pub.ID, "delete", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	checkAdmission(false)
	expireGrace(t, db, ctx, pub.ID)
	c, err := s.NextPublicationCollection(ctx, cert, backend)
	if err != nil || c == nil {
		t.Fatal("collection", err)
	}
	result := completedReport(*c)
	got := snapshotCommitSequence(t, ctx, s, func(store *Store) (PublicationTombstone, bool, error) {
		return store.CompletePublicationCollection(ctx, cert, result)
	}, func(committed bool) {
		var collected bool
		err := db.QueryRowContext(ctx, `SELECT collected_at IS NOT NULL AND collection IS NOT NULL FROM snapshot_publication_tombstones WHERE operation_id=$1`, tomb.OperationID).Scan(&collected)
		if err != nil || collected != committed || remoteHeld(t, db, ctx, pub.ID) == committed {
			t.Fatal("collection reservation", committed, collected, err)
		}
		checkAdmission(committed)
	})
	if got.OperationID != tomb.OperationID || got.CollectedAt == nil || got.Collection == nil {
		t.Fatal("wrong collection receipt")
	}
}

func TestPublicationCancellationCommitConfirmation(t *testing.T) {
	for _, dispatched := range []bool{false, true} {
		state := "canceled"
		if dispatched {
			state = "canceling"
		}
		t.Run(state, func(t *testing.T) {
			s, db, ctx, cert, snap, backend := publicationFixture(t)
			pub, _, err := s.CreatePublication(ctx, "operator", "project", snap.ID, "publish", backend)
			if err != nil {
				t.Fatal(err)
			}
			if dispatched {
				if export, err := s.NextPublication(ctx, cert, backend); err != nil || export == nil || export.PublicationID != pub.ID {
					t.Fatal("dispatch", err)
				}
			}
			got := snapshotCommitSequence(t, ctx, s, func(store *Store) (SnapshotPublication, bool, error) {
				return store.CancelPublication(ctx, "operator", "project", pub.ID, "cancel")
			}, func(committed bool) {
				var remote, staging, source, recorded bool
				err := db.QueryRowContext(ctx, `SELECT r.remote_released_at IS NOT NULL,r.staging_released_at IS NOT NULL,
					f.released_at IS NOT NULL,p.cancel_operation_id IS NOT NULL
					FROM snapshot_publications p JOIN snapshot_publication_reservations r ON p.id=r.publication_id
					JOIN snapshot_transfer_references f ON f.publication_id=p.id WHERE p.id=$1`, pub.ID).Scan(&remote, &staging, &source, &recorded)
				released := committed && !dispatched
				if err != nil || remote != released || staging != released || source != released || recorded != committed {
					t.Fatal("cancel holds", committed, remote, staging, source, recorded, err)
				}
			})
			if got.State != state || got.CancelOperationID == "" || got.ID != pub.ID {
				t.Fatal("wrong cancellation receipt")
			}
		})
	}
}

func TestSnapshotCaptureCommitConfirmation(t *testing.T) {
	s, db, ctx, cert, c := snapshotFixture(t, false, true)
	snap, _, err := s.CreateSnapshot(ctx, "operator", "project", c.MachineID, "capture")
	if err != nil {
		t.Fatal(err)
	}
	m := hostruntime.SnapshotManifest{Version: 1, Command: snap.Command, Consistency: "offline", Durability: "local_ready",
		Root: hostruntime.SnapshotDisk{Bytes: 128 << 20, SHA256: strings.Repeat("a", 64)}, Data: hostruntime.SnapshotDisk{Bytes: 128 << 20, SHA256: strings.Repeat("b", 64)}, CreatedAt: snap.Command.IssuedAt.Add(time.Millisecond)}
	result := hostruntime.SnapshotResult{Version: 1, OperationID: snap.CreateOperationID, CommandSHA256: snap.Command.SHA256(), SnapshotID: snap.ID, State: "ready", Manifest: &m, ManifestSHA256: m.SHA256()}
	got := snapshotCommitSequence(t, ctx, s, func(store *Store) (SnapshotCompletion, bool, error) {
		return store.CompleteSnapshot(ctx, cert, result)
	}, func(committed bool) {
		var released, ready bool
		err := db.QueryRowContext(ctx, `SELECT r.released_at IS NOT NULL,d.state='ready' FROM disk_snapshots d JOIN snapshot_reservations r ON d.id=r.snapshot_id WHERE d.id=$1`, snap.ID).Scan(&released, &ready)
		if err != nil || released || ready != committed {
			t.Fatal("snapshot reservation", committed, released, ready, err)
		}
	})
	if got.State != "ready" || !got.DiskReservationHeld || got.OperationID != snap.CreateOperationID {
		t.Fatal("wrong capture receipt", got)
	}
}
