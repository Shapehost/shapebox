//go:build integration

package machines

import (
	"errors"
	"reflect"
	"testing"
	"time"
)

// The target also takes over collection after source loss. Its collector
// must wait for durable import cleanup, even when the target's abort worker
// never received the acknowledgement and retries after collection.
func TestPublicationRestoreAbortCollectionAfterSourceLoss(t *testing.T) {
	s, db, ctx, _, snap, p, backend := publicationRestoreFixture(t)
	cert := addRestoreTarget(t, s, db, ctx, snap, "node-b", "bb")
	if _, err := db.ExecContext(ctx, `INSERT INTO project_memberships(project_id,user_id,role) VALUES('project','admin','owner')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE nodes SET last_heartbeat_at=clock_timestamp()-interval '1 hour' WHERE id=$1`, p.NodeID); err != nil {
		t.Fatal(err)
	}
	m, replay, err := s.RestorePublication(ctx, "operator", "project", p.ID, "restore", backend)
	if err != nil || replay || m.NodeID != "node-b" {
		t.Fatal("target placement", err)
	}
	c, err := s.NextCommand(ctx, cert)
	if err != nil || c == nil || c.OperationID != m.OperationID || c.PublicationRestore == nil {
		t.Fatal("target command", err)
	}
	if _, err := s.AckCommand(ctx, cert, c.OperationID, c.SHA256()); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.TombstonePublication(ctx, "operator", "project", p.ID, "delete", time.Hour); err != nil {
		t.Fatal(err)
	}
	expireGrace(t, db, ctx, p.ID)
	if _, _, err := s.ReassignPublicationCollection(ctx, "admin", "project", p.ID, "move", m.NodeID, CollectionSourceDeclaredLost, backend); err != nil {
		t.Fatal(err)
	}
	held := func() {
		t.Helper()
		recheckNow(t, db, ctx, p.ID)
		due := tombstoneState(t, db, ctx, p.ID).next
		work, err := s.NextPublicationCollectionFor(ctx, cert, backend, &backend)
		// Each poll must actually reschedule collection. A stale reason
		// from an earlier poll cannot establish a fresh deferral.
		state := tombstoneState(t, db, ctx, p.ID)
		if err != nil || work != nil || state.started || !state.next.After(due) || state.reason.String != "restore_reference" {
			t.Fatal("expected collection deferred by live restore", err)
		}
		if !restoreHoldsHeld(t, db, m.ID) || !state.held {
			t.Fatal("lost target or remote reservation before cleanup")
		}
	}
	held()
	a, replay, err := s.AbortPublicationRestore(ctx, "operator", "project", m.ID, "abort")
	if err != nil || replay || a.State != "requested" {
		t.Fatal("abort request", err)
	}
	held()
	drained, err := s.DrainPublicationRestoreAbort(ctx, cert, a.Abort)
	if err != nil || drained.State != "drained" {
		t.Fatal("drain", err)
	}
	held()
	if _, err := s.AuthorizePublicationRestoreAbort(ctx, cert, a.Abort); err != nil {
		t.Fatal("cleanup grant", err)
	}
	held()
	receipt := publicationAbortTestReceipt(t, drained)
	for _, commit := range []bool{false, true} {
		got, err := unconfirmedRelease(t, ctx, s, commit).CompletePublicationRestoreAbort(ctx, cert, receipt)
		if !errors.Is(err, errReleaseCommit) || !reflect.ValueOf(got).IsZero() {
			t.Fatal("unconfirmed cleanup result", err)
		}
		if !commit {
			held()
		}
	}

	// Only the target charges settle at cleanup. Capture the original
	// release time before the worker gets another chance to send its receipt.
	targetRelease := func() time.Time {
		t.Helper()
		var released time.Time
		if err := db.QueryRowContext(ctx, `SELECT f.released_at FROM publication_restore_references f
 JOIN machine_reservations r USING(machine_id)
 WHERE f.operation_id=$1 AND f.released_at=r.released_at AND f.released_at=r.compute_released_at`, c.OperationID).Scan(&released); err != nil {
			t.Fatal("target release", err)
		}
		return released
	}
	released := targetRelease()
	recheckNow(t, db, ctx, p.ID)
	work, err := s.NextPublicationCollectionFor(ctx, cert, backend, &backend)
	if err != nil || work == nil || work.PublicationID != p.ID || work.NodeID != m.NodeID || !remoteHeld(t, db, ctx, p.ID) {
		t.Fatal("expected collection with remote charge intact", err)
	}
	done, replay, err := s.CompletePublicationCollection(ctx, cert, completedReport(*work))
	if err != nil || replay || done.CollectedAt == nil || remoteHeld(t, db, ctx, p.ID) {
		t.Fatal("collection completion", err)
	}
	again, err := s.CompletePublicationRestoreAbort(ctx, cert, receipt)
	if err != nil || again.State != "released" || again.ReleasedAt == nil || !again.ReleasedAt.Equal(released) {
		t.Fatal("late cleanup replay", err)
	}
	if remoteHeld(t, db, ctx, p.ID) || !targetRelease().Equal(released) {
		t.Fatal("late replay changed the release")
	}
}
