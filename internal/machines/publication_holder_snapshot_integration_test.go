//go:build integration

package machines

import (
	"context"
	"testing"
	"time"
)

// Pause the detail read after it selected the tombstone. In the default
// reporting-only mode a real reassignment can commit while the reader is
// waiting for the collector report. The reply must describe one assignment.
func TestPublicationHolderReportDuringReassignment(t *testing.T) {
	s, db, ctx, certA, _, p, backend := publicationRestoreFixture(t)
	certB := reassignmentFixture(t, db, ctx)
	for node, role := range map[string]string{"node-a": PublicationRolePublisher, "node-b": PublicationRoleCollector} {
		if _, _, err := s.GrantPublicationCredentialHolder(ctx, "admin", node, backend, role); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.NextPublicationCollectionPageWithRole(ctx, certA, backend, &backend, PublicationRolePublisher); err != nil {
		t.Fatal(err)
	}
	if _, err := s.NextPublicationCollectionPageWithRole(ctx, certB, backend, &backend, PublicationRoleCollector); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.TombstonePublication(ctx, "operator", "project", p.ID, "delete", time.Hour); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	read := func() (*PublicationTombstone, error) {
		return s.GetPublicationTombstone(ctx, "operator", "project", p.ID)
	}
	check := func(row *PublicationTombstone, err error, node, role string) {
		t.Helper()
		if err != nil || row == nil {
			t.Fatalf("missing tombstone %v", err)
		}
		if row.CollectorHolders == nil {
			t.Fatal("missing pool holder count")
		}
		if row.CollectorNodeID != node || row.CollectorHolderRole != role || row.CollectorReportedRole != role || *row.CollectorHolders != 1 {
			t.Fatalf("want %s with role %s, got collector=%s holder=%s reported=%s count=%v", node, role, row.CollectorNodeID, row.CollectorHolderRole, row.CollectorReportedRole, *row.CollectorHolders)
		}
	}
	before, err := read()
	check(before, err, "node-a", PublicationRolePublisher)

	blocker, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Rollback()
	if _, err = blocker.ExecContext(ctx, "LOCK TABLE snapshot_publication_collector_reports IN ACCESS EXCLUSIVE MODE"); err != nil {
		t.Fatal(err)
	}
	var pid int
	if err = blocker.QueryRowContext(ctx, "SELECT pg_backend_pid()").Scan(&pid); err != nil {
		t.Fatal(err)
	}
	type result struct {
		row *PublicationTombstone
		err error
	}
	done := make(chan result, 1)
	go func() { row, err := read(); done <- result{row, err} }()
	for {
		var waiting bool
		if err = db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pg_locks WHERE NOT granted AND relation='snapshot_publication_collector_reports'::regclass AND $1=ANY(pg_blocking_pids(pid)))`, pid).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		select {
		case early := <-done:
			t.Fatalf("read returned before collector report: %v", early.err)
		case <-time.After(10 * time.Millisecond):
		}
	}
	move, replay, err := s.ReassignPublicationCollection(ctx, "admin", "project", p.ID, "move", "node-b", CollectionSourceDeclaredLost, backend)
	if err != nil || replay || move.FromNodeID != "node-a" || move.ToNodeID != "node-b" {
		t.Fatal(move, replay, err)
	}
	if err = blocker.Commit(); err != nil {
		t.Fatal(err)
	}
	during := <-done
	check(during.row, during.err, "node-a", PublicationRolePublisher)
	after, err := read()
	check(after, err, "node-b", PublicationRoleCollector)
}
