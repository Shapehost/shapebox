//go:build integration

package machines

import (
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
)

func TestPublicationHolderCommitConfirmation(t *testing.T) {
	for _, action := range []string{"grant", "revoke", "rotated"} {
		t.Run(action, func(t *testing.T) {
			s, db, ctx, _, _, p, backend := publicationRestoreFixture(t)
			reassignmentFixture(t, db, ctx)
			grant := func(store *Store) (PublicationCredentialHolder, bool, error) {
				return store.GrantPublicationCredentialHolder(ctx, "admin", "node-b", backend, PublicationRoleCollector)
			}
			do := grant
			var id string
			if action != "grant" {
				h, _, err := grant(s)
				if err != nil {
					t.Fatal(err)
				}
				id = h.ID
				if action == "revoke" {
					do = func(store *Store) (PublicationCredentialHolder, bool, error) {
						return store.RevokePublicationCredentialHolder(ctx, "admin", id)
					}
				} else {
					revokeNode(t, db, ctx, "node-b")
					do = func(store *Store) (PublicationCredentialHolder, bool, error) {
						return store.MarkPublicationCredentialRotated(ctx, "admin", id)
					}
				}
			}
			initial := auditCount(t, ctx, db)
			var recorded PublicationCredentialHolder
			got := snapshotCommitSequence(t, ctx, s, do, func(committed bool) {
				t.Helper()
				count := initial
				if committed {
					count++
				}
				if auditCount(t, ctx, db) != count || !remoteHeld(t, db, ctx, p.ID) {
					t.Fatal("audit count or remote hold")
				}
				list, err := s.ListPublicationCredentialHolders(ctx, "admin", "node-b")
				if err != nil {
					t.Fatal(err)
				}
				if action == "grant" && !committed {
					if len(list.Holders) != 0 {
						t.Fatal("rolled back grant persisted")
					}
					return
				}
				if len(list.Holders) != 1 {
					t.Fatal("holder count", len(list.Holders))
				}
				h := list.Holders[0]
				if id != "" && h.ID != id || h.RotationDue != (action == "rotated" && !committed) || (h.RotatedAt != nil) != (action == "rotated" && committed) || (h.RevokedAt != nil) != (action == "revoke" && committed) {
					t.Fatal("holder state")
				}
				if committed {
					if recorded.ID != "" && !reflect.DeepEqual(recorded, h) {
						t.Fatal("replay changed holder")
					}
					recorded = h
				}
			})
			if !reflect.DeepEqual(recorded, got) {
				t.Fatal("confirmed holder differs")
			}
			wantAudit(t, ctx, db, "publication.holder."+action, "admin", "", got.ID, "")
			for _, commit := range []bool{false, true} {
				page, err := unconfirmedRelease(t, ctx, s, commit).ListPublicationCredentialHolders(ctx, "admin", "node-b")
				if !errors.Is(err, errReleaseCommit) || !reflect.ValueOf(page).IsZero() {
					t.Fatal("unconfirmed inventory", err)
				}
			}
		})
	}
}

func TestPublicationRestoreGrantCommitConfirmation(t *testing.T) {
	s, db, ctx, cert, _, p, backend := publicationRestoreFixture(t)
	m, _, err := s.RestorePublication(ctx, "operator", "project", p.ID, "restore", backend)
	if err != nil {
		t.Fatal(err)
	}
	c, err := s.NextCommand(ctx, cert)
	if err != nil || c == nil || c.OperationID != m.OperationID {
		t.Fatal("restore command", err)
	}
	if _, err = s.AckCommand(ctx, cert, c.OperationID, c.SHA256()); err != nil {
		t.Fatal(err)
	}
	for _, scope := range []string{executiongrant.PublicationRestoreBeginScope, executiongrant.PublicationRestoreWriteScope, executiongrant.PublicationRestoreSealScope} {
		for _, commit := range []bool{false, true} {
			grant, err := unconfirmedRelease(t, ctx, s, commit).AuthorizePublicationRestore(ctx, cert, c.OperationID, c.SHA256(), scope, backend)
			if !errors.Is(err, errReleaseCommit) || !reflect.ValueOf(grant).IsZero() {
				t.Error("unconfirmed restore grant", scope, err)
			}
		}
		grant, err := s.AuthorizePublicationRestore(ctx, cert, c.OperationID, c.SHA256(), scope, backend)
		if err != nil || executiongrant.VerifyPublicationRestoreFor(s.signer.PublicKey(), grant, scope, c.SHA256(), c.NodeID, c.NodeGeneration, c.OperationID, time.Now()) != nil {
			t.Fatal("confirmed grant", scope, err)
		}
		var held bool
		err = db.QueryRowContext(ctx, `SELECT released_at IS NULL AND staging_mib=$2 FROM publication_restore_references WHERE operation_id=$1`, c.OperationID, PublicationStagingMiB).Scan(&held)
		if err != nil || !held || !remoteHeld(t, db, ctx, p.ID) {
			t.Fatal("restore reservations changed", scope, err)
		}
	}
}

func TestPublicationHolderAuditPrivacy(t *testing.T) {
	s, db, ctx, cert, _, _, backend := publicationRestoreFixture(t)
	initial := auditCount(t, ctx, db)
	digest := strings.Repeat("7d", 32)
	page, err := s.NextPublicationCollectionPageWithCredentialReport(ctx, cert, backend, &backend, PublicationRoleCollector, digest)
	if err != nil || page != nil || auditCount(t, ctx, db) != initial {
		t.Fatal("collector report should only record evidence", err)
	}

	h, replay, err := s.GrantPublicationCredentialHolder(ctx, "admin", "node-a", backend, PublicationRoleCollector)
	if err != nil || replay || h.ReportedAccessKeyIDSHA256 != digest {
		t.Fatal("grant with reported evidence", err)
	}
	checkAudit := func(action string, added int) {
		t.Helper()
		if got := auditCount(t, ctx, db); got != initial+added {
			t.Fatalf("%s: got %d audit events, want %d", action, got, initial+added)
		}
		wantAudit(t, ctx, db, "publication.holder."+action, "admin", "", h.ID, "")
	}
	checkAudit("grant", 1)
	withdrawn, replay, err := s.RevokePublicationCredentialHolder(ctx, "admin", h.ID)
	if err != nil || replay || withdrawn.RevokedAt == nil || withdrawn.ReportedAccessKeyIDSHA256 != digest {
		t.Fatal("withdrawal with reported evidence", err)
	}
	checkAudit("revoke", 2)
	list, err := s.ListPublicationCredentialHolders(ctx, "admin", "node-a")
	if err != nil {
		t.Fatal(err)
	}
	if got := holderByID(t, list, h.ID); got.RevokedAt == nil || got.ReportedAccessKeyIDSHA256 != digest {
		t.Fatal("withdrawn holder lost admin evidence")
	}

	revokeNode(t, db, ctx, "node-a")
	rotated, replay, err := s.MarkPublicationCredentialRotated(ctx, "admin", h.ID)
	if err != nil || replay || rotated.RotatedAt == nil || rotated.ReportedAccessKeyIDSHA256 != digest {
		t.Fatal("rotation with reported evidence", err)
	}
	checkAudit("rotated", 3)
	if auditMentions(t, ctx, db, digest) || auditMentions(t, ctx, db, "access_key_id") {
		t.Fatal("holder audit disclosed access key evidence")
	}
}
