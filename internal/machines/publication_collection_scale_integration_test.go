//go:build integration

package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/snapshotpublication"
)

// manyProtectors releases n more publications in the project, enough for the
// target's plan to need several pages.
func manyProtectors(t *testing.T, s *Store, db *sql.DB, cert *x509.Certificate, backend PublicationBackend, n int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	if e := s.ConfigurePublicationQuota(ctx, "admin", "project", PublicationQuota{RemoteMiB: 1 << 20, PendingLimit: 8}); e != nil {
		t.Fatal(e)
	}
	for _, q := range []string{`UPDATE project_quotas SET disk_mib=disk_mib*$1 WHERE project_id='project'`, `UPDATE node_capacities SET disk_mib=disk_mib*$1`} {
		if _, e := db.ExecContext(ctx, q, n+16); e != nil {
			t.Fatal(e)
		}
	}
	source := sourceMachine(t, s, ctx)
	for i := 0; i < n; i++ {
		publishReleased(t, s, ctx, cert, source, backend, fmt.Sprintf("protector-%03d", i), fmt.Sprintf("%064x", i+1))
	}
}

func fetchCollectionRun(t *testing.T, s *Store, ctx context.Context, cert *x509.Certificate, first *PublicationCollectionPage) PublicationCollectionRun {
	t.Helper()
	if first == nil {
		t.Fatal("no collection handed out")
	}
	pages := []PublicationCollectionPage{*first}
	for i := 1; i < first.Pages; i++ {
		page, e := s.PublicationCollectionPage(ctx, cert, PublicationCollectionPageRequest{PublicationID: first.PublicationID, TombstoneOperationID: first.TombstoneOperationID, PlanSHA256: first.PlanSHA256, Attempt: first.Attempt, Index: i})
		if e != nil {
			t.Fatal("page", i, e)
		}
		pages = append(pages, page)
	}
	run, e := AssemblePublicationCollection(pages)
	if e != nil {
		t.Fatal(e)
	}
	return run
}

func TestPublicationCollectionPagedHandOutAndDurableProgress(t *testing.T) {
	s, db, ctx, cert, _, p, backend := publicationRestoreFixture(t)
	manyProtectors(t, s, db, cert, backend, 90)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if _, _, e := s.TombstonePublication(ctx, "operator", "project", p.ID, "delete", time.Hour); e != nil {
		t.Fatal(e)
	}
	expireGrace(t, db, ctx, p.ID)
	reported := backend
	// A node that cannot fetch pages is never handed a plan that needs them,
	// and the collection is not started (which would fence uploads for nothing).
	if c, e := s.NextPublicationCollectionSinglePage(ctx, cert, backend, &reported); e != nil || c != nil {
		t.Fatal("multi-page plan handed to a single-page node", c, e)
	}
	var started sql.NullTime
	if e := db.QueryRowContext(ctx, `SELECT collection_started_at FROM snapshot_publication_tombstones WHERE publication_id=$1`, p.ID).Scan(&started); e != nil || started.Valid {
		t.Fatal("collection started for a single-page node", e)
	}

	first, e := s.NextPublicationCollectionPage(ctx, cert, backend, &reported)
	if e != nil || first == nil || first.Pages < 2 || first.Attempt != 1 || first.Progress != nil || first.ProtectorCount != 90 {
		t.Fatalf("paged hand-out %+v %v", first, e)
	}
	run := fetchCollectionRun(t, s, ctx, cert, first)
	if run.Collection.PlanSHA256 != first.PlanSHA256 || len(run.Collection.Plan.Protectors) != 90 {
		t.Fatal("assembled plan")
	}
	// Pages are served only for the current attempt, plan and index range.
	request := PublicationCollectionPageRequest{PublicationID: p.ID, TombstoneOperationID: first.TombstoneOperationID, PlanSHA256: first.PlanSHA256, Attempt: 1, Index: 1}
	for _, commit := range []bool{false, true} {
		fault := unconfirmedRelease(t, ctx, s, commit)
		if page, err := fault.PublicationCollectionPage(ctx, cert, request); !errors.Is(err, errReleaseCommit) || !reflect.ValueOf(page).IsZero() {
			t.Errorf("commit=%v unconfirmed protector page: %v", commit, err)
		}
	}
	for name, mutate := range map[string]func(r *PublicationCollectionPageRequest){
		"other attempt": func(r *PublicationCollectionPageRequest) { r.Attempt = 2 },
		"other plan":    func(r *PublicationCollectionPageRequest) { r.PlanSHA256 = strings.Repeat("0", 64) },
		"past the end":  func(r *PublicationCollectionPageRequest) { r.Index = first.Pages },
		"other tomb":    func(r *PublicationCollectionPageRequest) { r.TombstoneOperationID = strings.Repeat("0", 32) },
	} {
		bad := request
		mutate(&bad)
		if _, e := s.PublicationCollectionPage(ctx, cert, bad); !errors.Is(e, ErrConflict) {
			t.Errorf("%s: %v", name, e)
		}
	}
	if _, e := s.PublicationCollectionPage(ctx, cert, PublicationCollectionPageRequest{PublicationID: p.ID, TombstoneOperationID: first.TombstoneOperationID, PlanSHA256: first.PlanSHA256, Attempt: 1}); !errors.Is(e, ErrInvalid) {
		t.Fatal("page 0 is only handed out", e)
	}

	key := func(i int) string { return fmt.Sprintf("projects/project/chunks/raw/%064x", i) }
	report := func(attempt int, progress snapshotpublication.CollectionProgress) (snapshotpublication.CollectionProgress, bool, error) {
		return s.ReportPublicationCollectionProgress(ctx, cert, PublicationCollectionProgressReport{PublicationID: p.ID, TombstoneOperationID: first.TombstoneOperationID, PlanSHA256: first.PlanSHA256, Attempt: attempt, Progress: progress})
	}
	if _, replay, e := report(1, snapshotpublication.CollectionProgress{ChunkAfter: key(5), DeletedChunks: 3}); e != nil || replay {
		t.Fatal("progress", e)
	}
	if _, replay, e := report(1, snapshotpublication.CollectionProgress{ChunkAfter: key(5), DeletedChunks: 3}); e != nil || !replay {
		t.Fatal("progress replay", e)
	}
	if _, _, e := report(1, snapshotpublication.CollectionProgress{ChunkAfter: key(4), DeletedChunks: 2}); !errors.Is(e, ErrConflict) {
		t.Fatal("backwards progress accepted", e)
	}
	if _, _, e := report(1, snapshotpublication.CollectionProgress{Sweep: true}); !errors.Is(e, ErrInvalid) {
		t.Fatal("sweep progress for an ordinary plan", e)
	}
	if _, _, e := report(2, snapshotpublication.CollectionProgress{ChunkAfter: key(6), DeletedChunks: 4}); !errors.Is(e, ErrConflict) {
		t.Fatal("progress for a future attempt", e)
	}
	if _, _, e := report(1, snapshotpublication.CollectionProgress{ChunkAfter: key(7), DeletedChunks: 5}); e != nil {
		t.Fatal(e)
	}

	// The next hand-out is a new attempt of the same plan and resumes there;
	// the previous attempt loses its authority.
	second, e := s.NextPublicationCollectionPage(ctx, cert, backend, &reported)
	if e != nil || second == nil || second.Attempt != 2 || second.PlanSHA256 != first.PlanSHA256 || second.Progress == nil || second.Progress.ChunkAfter != key(7) || second.Progress.DeletedChunks != 5 {
		t.Fatalf("resumed hand-out %+v %v", second, e)
	}
	if _, e := s.PublicationCollectionPage(ctx, cert, request); !errors.Is(e, ErrConflict) {
		t.Fatal("superseded attempt fetched a page", e)
	}
	if _, _, e := report(1, snapshotpublication.CollectionProgress{ChunkAfter: key(8), DeletedChunks: 6}); !errors.Is(e, ErrConflict) {
		t.Fatal("superseded attempt recorded progress", e)
	}
	// No page or progress outside the lease.
	expireLease(t, db, ctx, p.ID)
	request.Attempt = 2
	if _, e := s.PublicationCollectionPage(ctx, cert, request); !errors.Is(e, ErrConflict) {
		t.Fatal("page after lease expiry", e)
	}
	if _, _, e := report(2, snapshotpublication.CollectionProgress{ChunkAfter: key(8), DeletedChunks: 6}); !errors.Is(e, ErrConflict) {
		t.Fatal("progress after lease expiry", e)
	}
	third, e := s.NextPublicationCollectionPage(ctx, cert, backend, &reported)
	if e != nil || third == nil || third.Attempt != 3 || third.Progress == nil || third.Progress.DeletedChunks != 5 {
		t.Fatalf("hand-out after lease %+v %v", third, e)
	}
	// Progress is bound to the exact plan: a hand-out whose plan differs from
	// the recorded one starts over (simulated by changing the recorded digest).
	if _, e := db.ExecContext(ctx, `UPDATE snapshot_publication_collection_runs SET plan_sha256=repeat('0',64) WHERE tombstone_operation_id=$1`, first.TombstoneOperationID); e != nil {
		t.Fatal(e)
	}
	fourth, e := s.NextPublicationCollectionPage(ctx, cert, backend, &reported)
	if e != nil || fourth == nil || fourth.Attempt != 4 || fourth.Progress != nil {
		t.Fatalf("progress carried to another plan %+v %v", fourth, e)
	}
	run = fetchCollectionRun(t, s, ctx, cert, fourth)
	if _, _, e = s.ReportPublicationCollectionProgress(ctx, cert, PublicationCollectionProgressReport{PublicationID: p.ID, TombstoneOperationID: fourth.TombstoneOperationID, PlanSHA256: fourth.PlanSHA256, Attempt: 4, Progress: snapshotpublication.CollectionProgress{ChunkAfter: key(9), DeletedChunks: 7}}); e != nil {
		t.Fatal(e)
	}

	// Completion must account for the recorded progress, then releases the
	// charge exactly once and drops the stored plan.
	result := completedReport(run.Collection)
	result.Report.ProtectorsRead = 90
	short := result
	if _, _, e = s.CompletePublicationCollection(ctx, cert, short); !errors.Is(e, ErrConflict) {
		t.Fatal("completion below recorded progress accepted", e)
	}
	result.Report.TargetChunks, result.Report.DeletedChunks, result.Report.RetainedSharedChunks = 12, 9, 3
	if !remoteHeld(t, db, ctx, p.ID) {
		t.Fatal("charge released early")
	}
	done, replay, e := s.CompletePublicationCollection(ctx, cert, result)
	if e != nil || replay || done.CollectedAt == nil || remoteHeld(t, db, ctx, p.ID) {
		t.Fatal("completion", e)
	}
	if _, replay, e = s.CompletePublicationCollection(ctx, cert, result); e != nil || !replay {
		t.Fatal("completion replay", e)
	}
	var planGone, collected bool
	if e = db.QueryRowContext(ctx, `SELECT plan IS NULL,collected_at IS NOT NULL FROM snapshot_publication_collection_runs WHERE tombstone_operation_id=$1`, first.TombstoneOperationID).Scan(&planGone, &collected); e != nil || !planGone || !collected {
		t.Fatal("collection run not closed", e)
	}
	if _, _, e = report(4, snapshotpublication.CollectionProgress{ChunkAfter: key(10), DeletedChunks: 8}); !errors.Is(e, ErrConflict) {
		t.Fatal("progress after completion", e)
	}
}

// Progress survives reassignment: the new collector resumes where the lost
// one stopped, and the old one can neither fetch pages nor record progress.
func TestPublicationCollectionProgressSurvivesReassignment(t *testing.T) {
	s, db, ctx, certA, _, p, backend := publicationRestoreFixture(t)
	certB := reassignmentFixture(t, db, ctx)
	if _, _, e := s.TombstonePublication(ctx, "operator", "project", p.ID, "delete", time.Hour); e != nil {
		t.Fatal(e)
	}
	expireGrace(t, db, ctx, p.ID)
	reported := backend
	first, e := s.NextPublicationCollectionPage(ctx, certA, backend, &reported)
	if e != nil || first == nil {
		t.Fatal(e)
	}
	progress := snapshotpublication.CollectionProgress{ChunkAfter: "projects/project/chunks/raw/" + strings.Repeat("1", 64), DeletedChunks: 1}
	in := PublicationCollectionProgressReport{PublicationID: p.ID, TombstoneOperationID: first.TombstoneOperationID, PlanSHA256: first.PlanSHA256, Attempt: first.Attempt, Progress: progress}
	if _, _, e = s.ReportPublicationCollectionProgress(ctx, certA, in); e != nil {
		t.Fatal(e)
	}
	expireLease(t, db, ctx, p.ID)
	if _, _, e = s.ReassignPublicationCollection(ctx, "admin", "project", p.ID, "move", "node-b", CollectionSourceDeclaredLost, backend); e != nil {
		t.Fatal(e)
	}
	in.Progress.ChunkAfter, in.Progress.DeletedChunks = "projects/project/chunks/raw/"+strings.Repeat("2", 64), 2
	if _, _, e = s.ReportPublicationCollectionProgress(ctx, certA, in); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("previous collector recorded progress", e)
	}
	second, e := s.NextPublicationCollectionPage(ctx, certB, backend, &reported)
	if e != nil || second == nil || second.NodeID != "node-b" || second.PlanSHA256 != first.PlanSHA256 || second.Progress == nil || second.Progress.DeletedChunks != 1 {
		t.Fatalf("new collector hand-out %+v %v", second, e)
	}
	in.Attempt = second.Attempt
	if _, _, e = s.ReportPublicationCollectionProgress(ctx, certB, in); e != nil {
		t.Fatal(e)
	}
}

// A reboot fence on the source machine stops pages and progress, and the
// collection-run table refuses writes for a fenced lineage at the database.
func TestPublicationCollectionRunsAreRebootFenced(t *testing.T) {
	s, db, ctx, cert, _, p, backend := publicationRestoreFixture(t)
	if _, _, e := s.TombstonePublication(ctx, "operator", "project", p.ID, "delete", time.Hour); e != nil {
		t.Fatal(e)
	}
	expireGrace(t, db, ctx, p.ID)
	reported := backend
	first, e := s.NextPublicationCollectionPage(ctx, cert, backend, &reported)
	if e != nil || first == nil {
		t.Fatal(e)
	}
	var machine string
	if e = db.QueryRowContext(ctx, `SELECT d.source_machine_id FROM snapshot_publications x JOIN disk_snapshots d ON d.id=x.snapshot_id WHERE x.id=$1`, p.ID).Scan(&machine); e != nil {
		t.Fatal(e)
	}
	unfence := fencePublicationSource(t, db, ctx, "node-a", "project", machine)
	in := PublicationCollectionProgressReport{PublicationID: p.ID, TombstoneOperationID: first.TombstoneOperationID, PlanSHA256: first.PlanSHA256, Attempt: first.Attempt, Progress: snapshotpublication.CollectionProgress{ChunkAfter: "projects/project/chunks/raw/" + strings.Repeat("1", 64), DeletedChunks: 1}}
	if _, _, e = s.ReportPublicationCollectionProgress(ctx, cert, in); !errors.Is(e, ErrConflict) {
		t.Fatal("progress recorded for a fenced source", e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE snapshot_publication_collection_runs SET progress_reports=progress_reports+1 WHERE tombstone_operation_id=$1`, first.TombstoneOperationID); e == nil || !strings.Contains(e.Error(), "reboot recovery fenced") {
		t.Fatal("fenced collection run written", e)
	}
	unfence()
	if _, _, e = s.ReportPublicationCollectionProgress(ctx, cert, in); e != nil {
		t.Fatal(e)
	}
}
