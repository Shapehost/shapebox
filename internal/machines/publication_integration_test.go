//go:build integration

package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"errors"
	"strings"
	"sync"
	"testing"
)

func publicationFixture(t *testing.T) (*Store, *sql.DB, context.Context, *x509.Certificate, Snapshot, PublicationBackend) {
	t.Helper()
	s, db, ctx, cert, c := snapshotFixture(t, false, true)
	snap := snapshotReady(t, s, ctx, cert, c, "publication-source")
	if e := s.ConfigurePublicationQuota(ctx, "admin", "project", PublicationQuota{RemoteMiB: 2048, PendingLimit: 8}); e != nil {
		t.Fatal(e)
	}
	return s, db, ctx, cert, snap, PublicationBackend{ID: "lab-store", ConfigSHA256: strings.Repeat("a", 64), Scope: "local", Enabled: true}
}
func TestPublicationAdmissionReplayChargesAndUndispatchedCancellation(t *testing.T) {
	s, db, ctx, cert, snap, backend := publicationFixture(t)
	pub, replayed, e := s.CreatePublication(ctx, "operator", "project", snap.ID, "publish", backend)
	if e != nil || replayed || pub.State != "pending" || pub.RemoteMiB != 256 || pub.StagingMiB != 40 || pub.Source.SourceManifestSHA256 != snap.ManifestSHA256 || pub.Backend.ConfigSHA256 != backend.ConfigSHA256 {
		t.Fatal("admission", pub, replayed, e)
	}
	var charges, refs int
	if e = db.QueryRowContext(ctx, `SELECT count(*) FROM snapshot_publication_reservations WHERE publication_id=$1 AND remote_released_at IS NULL AND staging_released_at IS NULL`, pub.ID).Scan(&charges); e != nil {
		t.Fatal(e)
	}
	if e = db.QueryRowContext(ctx, `SELECT count(*) FROM snapshot_transfer_references WHERE publication_id=$1 AND released_at IS NULL`, pub.ID).Scan(&refs); e != nil || charges != 1 || refs != 1 {
		t.Fatal("missing holds", charges, refs, e)
	}
	backend.Enabled = false
	if _, e = db.ExecContext(ctx, `UPDATE nodes SET reported_generation=repeat('9',64)`); e != nil {
		t.Fatal(e)
	}
	again, replayed, e := s.CreatePublication(ctx, "operator", "project", snap.ID, "publish", backend)
	if e != nil || !replayed || again.ID != pub.ID {
		t.Fatal("historical replay after backend/qualification disable", e)
	}
	changed := backend
	changed.ConfigSHA256 = strings.Repeat("b", 64)
	if _, _, e = s.CreatePublication(ctx, "operator", "project", snap.ID, "publish", changed); !errors.Is(e, ErrConflict) {
		t.Fatal("backend revision silently changed", e)
	}
	if _, _, e = s.DeleteSnapshot(ctx, "operator", "project", snap.ID, "cannot-delete"); !errors.Is(e, ErrConflict) {
		t.Fatal("transfer reference failed to fence deletion", e)
	}
	listed, e := s.ListPublications(ctx, "operator", "project")
	if e != nil || len(listed) != 1 || listed[0].ID != pub.ID {
		t.Fatal("list", e)
	}
	if _, e = s.GetPublication(ctx, "viewer", "project", pub.ID); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("viewer accepted", e)
	}
	if _, e = s.GetPublication(ctx, "foreign", "foreign-project", pub.ID); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("cross-project metadata exposed", e)
	}
	canceled, replayed, e := s.CancelPublication(ctx, "operator", "project", pub.ID, "cancel")
	if e != nil || replayed || canceled.State != "canceled" || canceled.CancelOperationID == "" {
		t.Fatal("cancel", e)
	}
	again, replayed, e = s.CancelPublication(ctx, "operator", "project", pub.ID, "cancel")
	if e != nil || !replayed || again.CancelOperationID != canceled.CancelOperationID {
		t.Fatal("cancel replay", e)
	}
	if e = db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM snapshot_publication_reservations WHERE remote_released_at IS NULL OR staging_released_at IS NULL)+(SELECT count(*) FROM snapshot_transfer_references WHERE released_at IS NULL)`).Scan(&charges); e != nil || charges != 0 {
		t.Fatal("canceled holds retained", charges, e)
	}
	var status string
	var revision int64
	if e = db.QueryRowContext(ctx, `SELECT status,revision FROM operations WHERE id=$1`, pub.OperationID).Scan(&status, &revision); e != nil || status != "canceled" || revision != 1 {
		t.Fatal("publish operation not durably canceled", status, revision, e)
	}
	if e = db.QueryRowContext(ctx, `SELECT status,revision FROM operations WHERE id=$1`, canceled.CancelOperationID).Scan(&status, &revision); e != nil || status != "succeeded" || revision != 2 {
		t.Fatal("cancel operation incomplete", status, revision, e)
	}
	rows, e := db.QueryContext(ctx, `SELECT event_type,operation_revision FROM outbox_events WHERE operation_id=$1 ORDER BY operation_revision`, canceled.CancelOperationID)
	if e != nil {
		t.Fatal(e)
	}
	var eventCount int64
	for rows.Next() {
		var kind string
		var revision int64
		if e = rows.Scan(&kind, &revision); e != nil {
			rows.Close()
			t.Fatal(e)
		}
		wantKind := "operation.transitioned"
		if eventCount == 0 {
			wantKind = "operation.requested"
		}
		if revision != eventCount || kind != wantKind {
			rows.Close()
			t.Fatal("cancel operation history gap or duplicate after replay", kind, revision, eventCount)
		}
		eventCount++
	}
	e = rows.Err()
	rows.Close()
	if e != nil || eventCount != 3 {
		t.Fatal("cancel operation event history incomplete", eventCount, e)
	}
	deletion, _, e := s.DeleteSnapshot(ctx, "operator", "project", snap.ID, "can-delete")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.AuthorizeSnapshot(ctx, cert, deletion.OperationID, deletion.CommandSHA256); e != nil {
		t.Fatal("cancellation did not unblock cleanup", e)
	}
}
func TestPublicationDefaultDisabledQuotaAndFreshQualification(t *testing.T) {
	for _, name := range []string{"backend disabled", "quota missing", "remote quota", "pending quota", "generation drift", "revoked", "staging project", "staging node"} {
		t.Run(name, func(t *testing.T) {
			s, db, ctx, _, snap, backend := publicationFixture(t)
			want := ErrQuotaExceeded
			switch name {
			case "backend disabled":
				backend.Enabled = false
				want = ErrNoCapacity
			case "quota missing":
				if _, e := db.ExecContext(ctx, `DELETE FROM snapshot_publication_quotas`); e != nil {
					t.Fatal(e)
				}
			case "remote quota":
				if e := s.ConfigurePublicationQuota(ctx, "admin", "project", PublicationQuota{RemoteMiB: 255, PendingLimit: 8}); e != nil {
					t.Fatal(e)
				}
			case "pending quota":
				if e := s.ConfigurePublicationQuota(ctx, "admin", "project", PublicationQuota{RemoteMiB: 2048, PendingLimit: 0}); e != nil {
					t.Fatal(e)
				}
			case "generation drift":
				if _, e := db.ExecContext(ctx, `UPDATE nodes SET reported_generation=repeat('9',64)`); e != nil {
					t.Fatal(e)
				}
				want = ErrNoCapacity
			case "revoked":
				if _, e := db.ExecContext(ctx, `UPDATE nodes SET state='Revoked',revoked_at=clock_timestamp()`); e != nil {
					t.Fatal(e)
				}
				want = ErrNoCapacity
			case "staging project", "staging node":
				tx, e := db.BeginTx(ctx, nil)
				if e != nil {
					t.Fatal(e)
				}
				u, e := usage(ctx, tx, "project_id", "project")
				tx.Rollback()
				if e != nil {
					t.Fatal(e)
				}
				if name == "staging project" {
					e = s.ConfigureQuota(ctx, "admin", "project", Quota{Pool: "lab", Machines: 20, VCPUs: 100, MemoryMiB: 100000, DiskMiB: u.DiskMiB})
				} else {
					e = s.ConfigureCapacity(ctx, "admin", "node-a", Capacity{VCPUs: 4, MemoryMiB: 4096, DiskMiB: u.DiskMiB})
					want = ErrNoCapacity
				}
				if e != nil {
					t.Fatal(e)
				}
			}
			if _, _, e := s.CreatePublication(ctx, "operator", "project", snap.ID, "denied", backend); !errors.Is(e, want) {
				t.Fatal("unexpected denial", e, want)
			}
			var n int
			if e := db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM snapshot_publications)+(SELECT count(*) FROM operations WHERE action='snapshot.publish')+(SELECT count(*) FROM snapshot_transfer_references)`).Scan(&n); e != nil || n != 0 {
				t.Fatal("denied admission leaked ownership", n, e)
			}
		})
	}
}
func TestPublicationPendingSlotSerializedAndQuotaCannotShrink(t *testing.T) {
	s, db, ctx, _, snap, backend := publicationFixture(t)
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	pubs := make(chan SnapshotPublication, 2)
	for _, key := range []string{"one", "two"} {
		wg.Add(1)
		go func(key string) {
			defer wg.Done()
			p, _, e := s.CreatePublication(ctx, "operator", "project", snap.ID, key, backend)
			errs <- e
			if e == nil {
				pubs <- p
			}
		}(key)
	}
	wg.Wait()
	close(errs)
	close(pubs)
	ok, denied := 0, 0
	for e := range errs {
		if e == nil {
			ok++
		} else if errors.Is(e, ErrNoCapacity) {
			denied++
		} else {
			t.Fatal(e)
		}
	}
	if ok != 1 || denied != 1 {
		t.Fatal("node pending slot oversubscribed", ok, denied)
	}
	if e := s.ConfigurePublicationQuota(ctx, "admin", "project", PublicationQuota{RemoteMiB: 255, PendingLimit: 8}); !errors.Is(e, ErrConflict) {
		t.Fatal("held remote charge ignored", e)
	}
	if e := s.ConfigurePublicationQuota(ctx, "admin", "project", PublicationQuota{RemoteMiB: 2048, PendingLimit: 0}); !errors.Is(e, ErrConflict) {
		t.Fatal("pending hold ignored", e)
	}
	p := <-pubs
	if _, e := db.ExecContext(ctx, `UPDATE snapshot_publications SET dispatch_started_at=clock_timestamp() WHERE id=$1`, p.ID); e != nil {
		t.Fatal(e)
	}
	if _, _, e := s.CancelPublication(ctx, "operator", "project", p.ID, "too-late"); !errors.Is(e, ErrConflict) {
		t.Fatal("dispatched work canceled as undispatched", e)
	}
	var n int
	if e := db.QueryRowContext(ctx, `SELECT count(*) FROM snapshot_transfer_references WHERE released_at IS NULL`).Scan(&n); e != nil || n != 1 {
		t.Fatal("dispatched reference released", n, e)
	}
}
func TestPublicationAdmissionDeleteRacePreservesExactlyOneOwner(t *testing.T) {
	s, db, ctx, _, snap, backend := publicationFixture(t)
	var wg sync.WaitGroup
	results := make(chan error, 2)
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _, e := s.CreatePublication(ctx, "operator", "project", snap.ID, "race-publish", backend)
		results <- e
	}()
	go func() {
		defer wg.Done()
		_, _, e := s.DeleteSnapshot(ctx, "operator", "project", snap.ID, "race-delete")
		results <- e
	}()
	wg.Wait()
	close(results)
	ok, denied := 0, 0
	for e := range results {
		if e == nil {
			ok++
		} else if errors.Is(e, ErrConflict) {
			denied++
		} else {
			t.Fatal(e)
		}
	}
	if ok != 1 || denied != 1 {
		t.Fatal("both delete and publication admitted", ok, denied)
	}
	var state string
	var refs int
	if e := db.QueryRowContext(ctx, `SELECT state FROM disk_snapshots WHERE id=$1`, snap.ID).Scan(&state); e != nil {
		t.Fatal(e)
	}
	if e := db.QueryRowContext(ctx, `SELECT count(*) FROM snapshot_transfer_references WHERE released_at IS NULL`).Scan(&refs); e != nil {
		t.Fatal(e)
	}
	if state == "deleting" && refs != 0 || state == "ready" && refs != 1 {
		t.Fatal("incoherent winner", state, refs)
	}
}
