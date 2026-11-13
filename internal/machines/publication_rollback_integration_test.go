//go:build integration

package machines

import "testing"

func TestPublicationOutboxFailureRollsBackAdmissionAndCancellation(t *testing.T) {
	s, db, ctx, _, snap, backend := publicationFixture(t)
	reject := func() {
		t.Helper()
		if _, err := db.ExecContext(ctx, `ALTER TABLE outbox_events ADD CONSTRAINT publication_injected_failure CHECK(false) NOT VALID`); err != nil {
			t.Fatal(err)
		}
	}
	restore := func() {
		t.Helper()
		if _, err := db.ExecContext(ctx, `ALTER TABLE outbox_events DROP CONSTRAINT publication_injected_failure`); err != nil {
			t.Fatal(err)
		}
	}
	reject()
	if _, _, err := s.CreatePublication(ctx, "operator", "project", snap.ID, "publish", backend); err == nil {
		t.Fatal("outbox failure ignored")
	}
	var n int
	if err := db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM snapshot_publications)+(SELECT count(*) FROM snapshot_publication_reservations)+(SELECT count(*) FROM snapshot_transfer_references)+(SELECT count(*) FROM operations WHERE action='snapshot.publish')`).Scan(&n); err != nil || n != 0 {
		t.Fatal("partial admission", n, err)
	}
	restore()
	p, replay, err := s.CreatePublication(ctx, "operator", "project", snap.ID, "publish", backend)
	if err != nil || replay {
		t.Fatal("failed admission retained identity", replay, err)
	}
	reject()
	if _, _, err = s.CancelPublication(ctx, "operator", "project", p.ID, "cancel"); err == nil {
		t.Fatal("cancel outbox failure ignored")
	}
	var intact bool
	if err = db.QueryRowContext(ctx, `SELECT p.state='pending' AND p.canceled_at IS NULL AND p.cancel_operation_id IS NULL AND o.status='pending' AND o.revision=0 AND r.remote_released_at IS NULL AND r.staging_released_at IS NULL AND f.released_at IS NULL FROM snapshot_publications p JOIN operations o ON o.id=p.operation_id JOIN snapshot_publication_reservations r ON r.publication_id=p.id JOIN snapshot_transfer_references f ON f.publication_id=p.id WHERE p.id=$1`, p.ID).Scan(&intact); err != nil || !intact {
		t.Fatal("partial cancellation", intact, err)
	}
	if err = db.QueryRowContext(ctx, `SELECT count(*) FROM operations WHERE action='snapshot.publish.cancel'`).Scan(&n); err != nil || n != 0 {
		t.Fatal("failed cancellation retained identity", n, err)
	}
	restore()
	if _, replay, err = s.CancelPublication(ctx, "operator", "project", p.ID, "cancel"); err != nil || replay {
		t.Fatal("cancel retry", replay, err)
	}
}
