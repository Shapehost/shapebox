//go:build integration

package machines

import (
	"errors"
	"testing"
)

func TestTeardownPublicationHolds(t *testing.T) {
	s, db, ctx, _, snap, backend := publicationFixture(t)
	_, _, err := s.CreatePublication(ctx, "operator", "project", snap.ID, "publish", backend)
	if err != nil {
		t.Fatal(err)
	}
	// The publication fixture owns an active source. Isolate the publication
	// checks by releasing other charges only inside this rolled-back transaction.
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	exec := func(query string) {
		t.Helper()
		r, e := tx.ExecContext(ctx, query)
		if e != nil {
			t.Fatal(e)
		}
		if n, e := r.RowsAffected(); e != nil || n != 1 {
			t.Fatal(n, e)
		}
	}
	check := func(want error) {
		t.Helper()
		if err := teardownStorageHolds(ctx, tx, snap.NodeID); !errors.Is(err, want) {
			t.Fatalf("holds %v want %v", err, want)
		}
	}
	exec("UPDATE machine_reservations SET released_at=now(),compute_released_at=now()")
	exec("UPDATE snapshot_reservations SET released_at=now()")
	exec("UPDATE snapshot_transfer_references SET released_at=now()")
	check(ErrConflict)
	exec("UPDATE snapshot_publication_reservations SET staging_released_at=now()")
	check(ErrConflict)
	exec("UPDATE snapshot_publication_reservations SET remote_released_at=now()")
	check(nil)
	exec("UPDATE snapshot_transfer_references SET released_at=NULL")
	check(ErrConflict)
}
