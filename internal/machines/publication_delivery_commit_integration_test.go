//go:build integration

package machines

import (
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/executiongrant"
)

func TestPublicationDeliveryCommitConfirmation(t *testing.T) {
	for _, path := range []string{"verify", "cancel"} {
		t.Run(path, func(t *testing.T) {
			s, db, ctx, cert, snap, backend := publicationFixture(t)
			admit := func(store *Store) (SnapshotPublication, bool, error) {
				return store.CreatePublication(ctx, "operator", "project", snap.ID, "publish", backend)
			}
			before := auditCount(t, ctx, db)
			for _, commit := range []bool{false, true, true} {
				p, replay, err := admit(unconfirmedRelease(t, ctx, s, commit))
				checkRecoveryError(t, "admit", err, p, replay)
				var count int
				if err = db.QueryRowContext(ctx, "SELECT count(*) FROM snapshot_publications").Scan(&count); err != nil || (count == 1) != commit || count > 1 {
					t.Fatal("admissions", count, err)
				}
			}
			p, replay, err := admit(s)
			if err != nil || !replay || auditCount(t, ctx, db) != before+1 {
				t.Fatal("admission retry", err)
			}
			for _, commit := range []bool{false, true, true} {
				fault := unconfirmedRelease(t, ctx, s, commit)
				got, err := fault.GetPublication(ctx, "operator", "project", p.ID)
				checkRecoveryError(t, "read", err, got)
				list, err := fault.ListPublications(ctx, "operator", "project")
				checkRecoveryError(t, "list", err, list)
				cmd, err := fault.dispatchPublication(ctx, cert, p.ID, backend, true)
				checkRecoveryError(t, "dispatch", err, cmd)
				var count int
				if err = db.QueryRowContext(ctx, "SELECT count(*) FROM snapshot_publication_dispatch WHERE publication_id=$1", p.ID).Scan(&count); err != nil || (count == 1) != commit || count > 1 {
					t.Fatal("dispatches", count, err)
				}
			}
			c, err := s.NextPublication(ctx, cert, backend)
			if err != nil || c == nil || c.PublicationID != p.ID {
				t.Fatal("dispatch retry", err)
			}
			for _, commit := range []bool{false, true} {
				a, err := unconfirmedRelease(t, ctx, s, commit).AuthorizePublication(ctx, cert, p.ID, c.SHA256(), executiongrant.SnapshotExportBeginScope, backend)
				checkRecoveryError(t, "authorize", err, a)
			}
			if _, err = s.AuthorizePublication(ctx, cert, p.ID, c.SHA256(), executiongrant.SnapshotExportBeginScope, backend); err != nil {
				t.Fatal(err)
			}
			if path == "cancel" {
				if _, _, err = s.CancelPublication(ctx, "operator", "project", p.ID, "cancel"); err != nil {
					t.Fatal(err)
				}
				cancel, found, err := s.NextPublicationCancellation(ctx, cert)
				if err != nil || !found || !cancel.ValidFor(*c) {
					t.Fatal("cancel", err)
				}
				for _, commit := range []bool{false, true, true} {
					fault := unconfirmedRelease(t, ctx, s, commit)
					request, found, err := fault.GetPublicationCancellation(ctx, cert, p.ID, c.SHA256())
					checkRecoveryError(t, "lookup", err, request, found)
					drained, replay, err := fault.CompletePublicationDrain(ctx, cert, cancel)
					checkRecoveryError(t, "drain", err, drained, replay)
				}
				drained, replay, err := s.CompletePublicationDrain(ctx, cert, cancel)
				if err != nil || !replay || !drained.ValidFor(*c) {
					t.Fatal("drain replay", err)
				}
			} else {
				result := PublicationResult{Command: *c, ManifestSHA256: strings.Repeat("e", 64)}
				before := auditCount(t, ctx, db)
				for _, commit := range []bool{false, true, true} {
					done, replay, err := unconfirmedRelease(t, ctx, s, commit).CompletePublication(ctx, cert, result)
					checkRecoveryError(t, "verification", err, done, replay)
				}
				done, replay, err := s.CompletePublication(ctx, cert, result)
				if err != nil || !replay || !done.ValidFor(*c) || auditCount(t, ctx, db) != before+1 {
					t.Fatal("verification replay", err)
				}
			}
			var held bool
			if err = db.QueryRowContext(ctx, "SELECT remote_released_at IS NULL AND staging_released_at IS NULL FROM snapshot_publication_reservations WHERE publication_id=$1", p.ID).Scan(&held); err != nil || !held {
				t.Fatal("released before proof", err)
			}
		})
	}
}
