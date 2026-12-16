//go:build integration

package machines

import (
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/snapshotpublication"
)

func TestPublicationRetentionCommitConfirmation(t *testing.T) {
	for _, action := range []string{"delete", "revoke", "reassign"} {
		t.Run(action, func(t *testing.T) {
			s, db, ctx, _, _, p, backend := publicationRestoreFixture(t)
			if action == "reassign" {
				reassignmentFixture(t, db, ctx)
			}
			if action != "delete" {
				if _, _, err := s.TombstonePublication(ctx, "operator", "project", p.ID, "delete", time.Hour); err != nil {
					t.Fatal(err)
				}
			}
			initial := auditCount(t, ctx, db)
			check := func(committed bool) {
				t.Helper()
				var rows, revoked, moved int
				err := db.QueryRowContext(ctx, `SELECT count(*),count(revoked_at),count(*) FILTER(WHERE collector_node_id='node-b') FROM snapshot_publication_tombstones WHERE publication_id=$1`, p.ID).Scan(&rows, &revoked, &moved)
				if err != nil || rows > 1 || (rows == 1) != (action != "delete" || committed) || (revoked == 1) != (action == "revoke" && committed) || (moved == 1) != (action == "reassign" && committed) {
					t.Fatal("tombstone", rows, revoked, moved, err)
				}
				want := initial
				if committed {
					want++
				}
				if auditCount(t, ctx, db) != want || !remoteHeld(t, db, ctx, p.ID) {
					t.Fatal("unexpected audit count or remote release")
				}
			}
			if action == "reassign" {
				got := snapshotCommitSequence(t, ctx, s, func(store *Store) (PublicationCollectionAssignment, bool, error) {
					return store.ReassignPublicationCollection(ctx, "admin", "project", p.ID, "move", "node-b", CollectionSourceDeclaredLost, backend)
				}, check)
				if got.FromNodeID != "node-a" || got.ToNodeID != "node-b" {
					t.Fatal("wrong collector assignment")
				}
				return
			}
			got := snapshotCommitSequence(t, ctx, s, func(store *Store) (PublicationTombstone, bool, error) {
				if action == "revoke" {
					return store.RevokePublicationTombstone(ctx, "operator", "project", p.ID, "revoke")
				}
				return store.TombstonePublication(ctx, "operator", "project", p.ID, "delete", time.Hour)
			}, check)
			if got.PublicationID != p.ID || (got.RevokedAt != nil) != (action == "revoke") {
				t.Fatal("wrong tombstone")
			}
		})
	}
}

func TestPublicationCollectionDispatchCommitConfirmation(t *testing.T) {
	s, db, ctx, cert, _, p, backend := publicationRestoreFixture(t)
	if _, _, err := s.TombstonePublication(ctx, "operator", "project", p.ID, "delete", time.Hour); err != nil {
		t.Fatal(err)
	}
	expireGrace(t, db, ctx, p.ID)
	for _, commit := range []bool{false, true} {
		if got, err := unconfirmedRelease(t, ctx, s, commit).GetPublicationTombstone(ctx, "operator", "project", p.ID); !errors.Is(err, errReleaseCommit) || got != nil {
			t.Errorf("commit=%v tombstone read: %v", commit, err)
		}
		// Commit collector reporting and candidate selection normally.
		fault := unconfirmedAfter(t, ctx, s, commit, 2)
		page, plan, err := fault.handOutPublicationCollection(ctx, cert, backend, &backend, "", "", 0)
		if !errors.Is(err, errReleaseCommit) || page != nil || plan != nil {
			t.Errorf("commit=%v page=%v plan=%v err=%v", commit, page != nil, plan != nil, err)
		}
		got, err := s.GetPublicationTombstone(ctx, "operator", "project", p.ID)
		if err != nil || got == nil || (got.CollectionStartedAt != nil) != commit || !remoteHeld(t, db, ctx, p.ID) {
			t.Fatal("dispatch state", err)
		}
	}
	first, err := s.NextPublicationCollectionPage(ctx, cert, backend, &backend)
	if err != nil || first == nil || first.Attempt != 2 {
		t.Fatal("dispatch retry", err)
	}
	in := PublicationCollectionProgressReport{PublicationID: p.ID, TombstoneOperationID: first.TombstoneOperationID, PlanSHA256: first.PlanSHA256, Attempt: first.Attempt, Progress: snapshotpublication.CollectionProgress{ChunkAfter: "projects/project/chunks/raw/" + strings.Repeat("a", 64), DeletedChunks: 1}}
	got := snapshotCommitSequence(t, ctx, s, func(store *Store) (snapshotpublication.CollectionProgress, bool, error) {
		return store.ReportPublicationCollectionProgress(ctx, cert, in)
	}, func(committed bool) {
		var n int
		err := db.QueryRowContext(ctx, `SELECT progress_reports FROM snapshot_publication_collection_runs WHERE tombstone_operation_id=$1`, in.TombstoneOperationID).Scan(&n)
		if err != nil || n > 1 || (n == 1) != committed || !remoteHeld(t, db, ctx, p.ID) {
			t.Fatal("progress", n, err)
		}
	})
	if !reflect.DeepEqual(got, in.Progress) {
		t.Fatal("progress changed")
	}
}
