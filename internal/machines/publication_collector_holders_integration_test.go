//go:build integration

package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
)

// SNP-06/SNP-13 S3 (design §3.2): under publication_collector_holders
// "enforce", collection is handed out, kept and reassigned only to an
// eligible collector holder, ineligible due tombstones are skipped without a
// write and show a holder stranded reason, and nothing falls back to a node
// that is not a holder. "off" leaves selection unchanged (every other
// publication retention test runs with "off").
func TestPublicationCollectorHoldersEnforced(t *testing.T) {
	s, db, ctx, certA, _, p, backend := publicationRestoreFixture(t)
	certB := reassignmentFixture(t, db, ctx)
	var artifacts []byte
	if e := db.QueryRowContext(ctx, `SELECT manifest FROM node_artifact_policies LIMIT 1`).Scan(&artifacts); e != nil {
		t.Fatal(e)
	}
	addQualifiedNode(t, db, ctx, "node-c", strings.Repeat("c", 32), "cc", string(artifacts))
	deliveryCert(t, db, ctx, "node-c")
	for _, bad := range []string{"on", "Enforce", "true"} {
		if e := s.SetPublicationCollectorHolders(bad); !errors.Is(e, ErrInvalid) {
			t.Fatal("mode accepted", bad, e)
		}
	}
	if e := s.SetPublicationCollectorHolders(PublicationCollectorHoldersEnforce); e != nil {
		t.Fatal(e)
	}
	if _, _, e := s.TombstonePublication(ctx, "operator", "project", p.ID, "delete", time.Hour); e != nil {
		t.Fatal(e)
	}
	expireGrace(t, db, ctx, p.ID)

	stranded := func() string {
		t.Helper()
		tomb, e := s.GetPublicationTombstone(ctx, "operator", "project", p.ID)
		if e != nil || tomb == nil {
			t.Fatal(tomb, e)
		}
		return tomb.StrandedReason
	}
	gauge := func(reason string) int64 {
		t.Helper()
		counts, e := s.ObservabilitySnapshot(ctx)
		if e != nil {
			t.Fatal(e)
		}
		for _, c := range counts.PublicationTombstonesStranded {
			if c.State == reason {
				return c.Count
			}
		}
		return 0
	}
	untouched := func(step string) {
		t.Helper()
		var started bool
		var deferred sql.NullString
		if e := db.QueryRowContext(ctx, `SELECT collection_started_at IS NOT NULL,deferred_reason FROM snapshot_publication_tombstones WHERE publication_id=$1 AND revoked_at IS NULL`, p.ID).Scan(&started, &deferred); e != nil || started || deferred.Valid {
			t.Fatal(step, "wrote the tombstone", started, deferred, e)
		}
	}
	handOut := func(cert *x509.Certificate, reported *PublicationBackend, role string) *PublicationCollection {
		t.Helper()
		c, e := s.NextPublicationCollectionSinglePageWithRole(ctx, cert, backend, reported, role)
		if e != nil {
			t.Fatal(e)
		}
		return c
	}
	grant := func(node, role string) PublicationCredentialHolder {
		t.Helper()
		h, _, e := s.GrantPublicationCredentialHolder(ctx, "admin", node, backend, role)
		if e != nil {
			t.Fatal(e)
		}
		return h
	}
	withdraw := func(h PublicationCredentialHolder) {
		t.Helper()
		if _, _, e := s.RevokePublicationCredentialHolder(ctx, "admin", h.ID); e != nil {
			t.Fatal(e)
		}
	}

	// No collector holder in the pool: the source reporting collector is not
	// handed its own tombstone, and nothing is written.
	if c := handOut(certA, &backend, PublicationRoleCollector); c != nil {
		t.Fatal("handed out without any holder", c)
	}
	untouched("no holder")
	if got := stranded(); got != StrandedNoCollectorHolder || gauge(StrandedNoCollectorHolder) != 1 {
		t.Fatal("no holder", got, gauge(StrandedNoCollectorHolder))
	}
	// A publisher holder is not a collector holder.
	pub := grant("node-a", PublicationRolePublisher)
	if c := handOut(certA, &backend, PublicationRoleCollector); c != nil || stranded() != StrandedNoCollectorHolder {
		t.Fatal("publisher holder handed collection", c, stranded())
	}
	withdraw(pub)
	// Another node of the pool holds the role; the collector does not.
	c3 := grant("node-c", PublicationRoleCollector)
	if c := handOut(certA, &backend, PublicationRoleCollector); c != nil || stranded() != StrandedCollectorNotHolder {
		t.Fatal("non-holder collector", c, stranded())
	}
	untouched("not holder")
	// Holders of revoked nodes (a fenced restore revokes without
	// withdrawing) and of nodes outside the project's pool do not count.
	if _, e := db.ExecContext(ctx, `UPDATE nodes SET pool='other' WHERE id='node-c'`); e != nil {
		t.Fatal(e)
	}
	if got := stranded(); got != StrandedNoCollectorHolder {
		t.Fatal("holder outside the pool counted", got)
	}
	if _, e := db.ExecContext(ctx, `UPDATE nodes SET pool='lab' WHERE id='node-c'`); e != nil {
		t.Fatal(e)
	}
	revokeNode(t, db, ctx, "node-c")
	if got := stranded(); got != StrandedNoCollectorHolder {
		t.Fatal("revoked node's live holder counted", got)
	}
	withdraw(c3)
	if got := stranded(); got != StrandedNoCollectorHolder {
		t.Fatal("withdrawn holder counted", got)
	}

	// The collector holds the role: its own report decides (condition 2).
	a := grant("node-a", PublicationRoleCollector)
	for _, r := range []struct {
		reported *PublicationBackend
		role     string
	}{{&backend, PublicationRolePublisher}, {&backend, ""}, {nil, ""}, {nil, PublicationRoleCollector}} {
		if c := handOut(certA, r.reported, r.role); c != nil {
			t.Fatal("handed out to a collector reporting", r.reported, r.role)
		}
		if got := stranded(); got != StrandedCollectorRoleMismatch {
			t.Fatal("role mismatch", r.reported, r.role, got)
		}
	}
	untouched("role mismatch")
	// The report reasons still come first.
	if _, e := db.ExecContext(ctx, `UPDATE snapshot_publication_collector_reports SET reported_at=clock_timestamp()-interval '2 hours' WHERE node_id='node-a'`); e != nil {
		t.Fatal(e)
	}
	if got := stranded(); got != "collector_not_reporting" {
		t.Fatal("report reason precedence", got)
	}
	// Eligible: handed out.
	c := handOut(certA, &backend, PublicationRoleCollector)
	if c == nil || c.NodeID != "node-a" || stranded() != "" || gauge(StrandedCollectorRoleMismatch) != 0 {
		t.Fatal("eligible collector", c, stranded())
	}

	// A withdrawal mid-run stops the run at its next request: progress and
	// completion are refused, and the tombstone and remote charge are kept.
	withdraw(a)
	progress := PublicationCollectionProgressReport{PublicationID: p.ID, TombstoneOperationID: c.TombstoneOperationID, PlanSHA256: c.PlanSHA256, Attempt: 1, Progress: snapshotpublication.CollectionProgress{}}
	if _, _, e := s.ReportPublicationCollectionProgress(ctx, certA, progress); !errors.Is(e, ErrConflict) {
		t.Fatal("progress after withdrawal", e)
	}
	if _, _, e := s.CompletePublicationCollection(ctx, certA, completedReport(*c)); !errors.Is(e, ErrConflict) {
		t.Fatal("completion after withdrawal", e)
	}
	if !remoteHeld(t, db, ctx, p.ID) || stranded() != StrandedNoCollectorHolder {
		t.Fatal("withdrawal released the charge", stranded())
	}
	if again := handOut(certA, &backend, PublicationRoleCollector); again != nil {
		t.Fatal("started collection handed out after withdrawal", again)
	}

	// Reassignment toward an ineligible target is a typed 409.
	expireLease(t, db, ctx, p.ID)
	reassign := func(key string) (PublicationCollectionAssignment, error) {
		a, _, e := s.ReassignPublicationCollection(ctx, "admin", "project", p.ID, key, "node-b", CollectionSourceDeclaredLost, backend)
		return a, e
	}
	if _, e := reassign("none"); holderRefusalReason(e) != HolderRefusalNoCollectorHolder || !errors.Is(e, ErrConflict) {
		t.Fatal("reassigned with no holder", e)
	}
	a2 := grant("node-a", PublicationRoleCollector)
	if _, e := reassign("not-holder"); holderRefusalReason(e) != HolderRefusalTargetNotHolder {
		t.Fatal("reassigned to a non-holder", e)
	}
	bPub := grant("node-b", PublicationRolePublisher)
	if _, e := reassign("publisher-holder"); holderRefusalReason(e) != HolderRefusalTargetNotHolder {
		t.Fatal("reassigned to a publisher holder", e)
	}
	withdraw(bPub)
	b := grant("node-b", PublicationRoleCollector)
	if _, e := reassign("unreported"); holderRefusalReason(e) != HolderRefusalTargetRole {
		t.Fatal("reassigned to a holder that never reported", e)
	}
	if handOut(certB, &backend, PublicationRolePublisher) != nil {
		t.Fatal("node-b handed work")
	}
	if _, e := reassign("reports-publisher"); holderRefusalReason(e) != HolderRefusalTargetRole {
		t.Fatal("reassigned to a holder reporting publisher", e)
	}
	other := backend
	other.ConfigSHA256 = strings.Repeat("c", 64)
	if handOut(certB, &other, PublicationRoleCollector) != nil {
		t.Fatal("node-b handed work")
	}
	if _, e := reassign("reports-other"); holderRefusalReason(e) != HolderRefusalTargetRole {
		t.Fatal("reassigned to a holder reporting another identity", e)
	}
	if handOut(certB, &backend, PublicationRoleCollector) != nil {
		t.Fatal("node-b handed work")
	}
	if _, e := db.ExecContext(ctx, `UPDATE snapshot_publication_collector_reports SET reported_at=clock_timestamp()-interval '2 hours' WHERE node_id='node-b'`); e != nil {
		t.Fatal(e)
	}
	if _, e := reassign("stale"); holderRefusalReason(e) != HolderRefusalTargetRole {
		t.Fatal("reassigned to a holder with a stale report", e)
	}
	if handOut(certB, &backend, PublicationRoleCollector) != nil {
		t.Fatal("node-b handed work")
	}
	var refused int
	if e := db.QueryRowContext(ctx, `SELECT count(*) FROM snapshot_publication_collection_assignments WHERE publication_id=$1`, p.ID).Scan(&refused); e != nil || refused != 0 {
		t.Fatal("refused reassignment recorded", refused, e)
	}
	moved, e := reassign("eligible")
	if e != nil || moved.ToNodeID != "node-b" {
		t.Fatal("reassign to an eligible holder", moved, e)
	}
	done := handOut(certB, &backend, PublicationRoleCollector)
	if done == nil || done.NodeID != "node-b" || done.PlanSHA256 != c.PlanSHA256 {
		t.Fatal("new collector", done)
	}
	if _, replay, e := s.CompletePublicationCollection(ctx, certB, completedReport(*done)); e != nil || replay || remoteHeld(t, db, ctx, p.ID) {
		t.Fatal("completion by the eligible collector", e)
	}
	// A collected tombstone's completion replay needs no holder row.
	withdraw(a2)
	withdraw(b)
	if _, replay, e := s.CompletePublicationCollection(ctx, certB, completedReport(*done)); e != nil || !replay {
		t.Fatal("completion replay", e)
	}
}

// releasedPublication publishes snap to backend and drives it to released,
// as publicationRestoreFixture does.
func releasedPublication(t *testing.T, s *Store, ctx context.Context, cert *x509.Certificate, snap Snapshot, backend PublicationBackend, key string) SnapshotPublication {
	t.Helper()
	p, _, e := s.CreatePublication(ctx, "operator", "project", snap.ID, key, backend)
	if e != nil {
		t.Fatal(e)
	}
	export, e := s.NextPublication(ctx, cert, backend)
	if e != nil || export == nil || export.PublicationID != p.ID {
		t.Fatal("export", export, e)
	}
	completion, _, e := s.CompletePublication(ctx, cert, PublicationResult{Command: *export, ManifestSHA256: strings.Repeat("e", 64)})
	if e != nil {
		t.Fatal(e)
	}
	receipt := hostruntime.ExportStatus{Version: 1, Command: *export, CommandSHA256: export.SHA256(), State: "released", Decision: &completion.Decision}
	if _, _, e = s.CompletePublicationRelease(ctx, cert, receipt); e != nil {
		t.Fatal(e)
	}
	return p
}

// SNP-06/SNP-13 S4 (design §3.2): under "enforce" a new tombstone's
// collector is its source node when that node is an eligible collector, and
// otherwise the eligible node of the pool with the fewest live, uncollected
// tombstones (ties by node ID), recorded once as source_not_collector with
// the delete request's operation. With none, the source stays and strands.
func TestPublicationCollectorHoldersInitialPick(t *testing.T) {
	s, db, ctx, certA, c := snapshotFixture(t, true, true)
	if e := s.ConfigurePublicationQuota(ctx, "admin", "project", PublicationQuota{RemoteMiB: 2048, PendingLimit: 8}); e != nil {
		t.Fatal(e)
	}
	backend := PublicationBackend{ID: "lab-store", ConfigSHA256: strings.Repeat("a", 64), Scope: "local", Enabled: true}
	p1 := releasedPublication(t, s, ctx, certA, snapshotReady(t, s, ctx, certA, c, "pick-1"), backend, "publish-1")
	p2 := releasedPublication(t, s, ctx, certA, snapshotReady(t, s, ctx, certA, c, "pick-2"), backend, "publish-2")
	certB := reassignmentFixture(t, db, ctx)
	var artifacts []byte
	if e := db.QueryRowContext(ctx, `SELECT manifest FROM node_artifact_policies LIMIT 1`).Scan(&artifacts); e != nil {
		t.Fatal(e)
	}
	addQualifiedNode(t, db, ctx, "node-c", strings.Repeat("c", 32), "cc", string(artifacts))
	certC := deliveryCert(t, db, ctx, "node-c")
	if e := s.SetPublicationCollectorHolders(PublicationCollectorHoldersEnforce); e != nil {
		t.Fatal(e)
	}
	report := func(cert *x509.Certificate) {
		t.Helper()
		if _, e := s.NextPublicationCollectionSinglePageWithRole(ctx, cert, backend, &backend, PublicationRoleCollector); e != nil {
			t.Fatal(e)
		}
	}
	grantRole := func(node, role string) PublicationCredentialHolder {
		t.Helper()
		h, _, e := s.GrantPublicationCredentialHolder(ctx, "admin", node, backend, role)
		if e != nil {
			t.Fatal(e)
		}
		return h
	}
	grant := func(node string) PublicationCredentialHolder { return grantRole(node, PublicationRoleCollector) }
	seq := 0
	tombstone := func(p SnapshotPublication) PublicationTombstone {
		t.Helper()
		seq++
		key := "delete-" + strconv.Itoa(seq)
		tomb, replay, e := s.TombstonePublication(ctx, "operator", "project", p.ID, key, time.Hour)
		if e != nil || replay {
			t.Fatal("tombstone", e)
		}
		again, replay, e := s.TombstonePublication(ctx, "operator", "project", p.ID, key, time.Hour)
		if e != nil || !replay || again.CollectorNodeID != tomb.CollectorNodeID {
			t.Fatal("tombstone replay", again, e)
		}
		return tomb
	}
	undo := func(p SnapshotPublication) {
		t.Helper()
		seq++
		if _, _, e := s.RevokePublicationTombstone(ctx, "operator", "project", p.ID, "undo-"+strconv.Itoa(seq)); e != nil {
			t.Fatal(e)
		}
	}
	picks := func(tomb PublicationTombstone) []PublicationCollectionAssignment {
		t.Helper()
		rows, e := db.QueryContext(ctx, `SELECT `+assignmentColumns+` FROM snapshot_publication_collection_assignments WHERE tombstone_operation_id=$1`, tomb.OperationID)
		if e != nil {
			t.Fatal(e)
		}
		defer rows.Close()
		var out []PublicationCollectionAssignment
		for rows.Next() {
			a, e := scanAssignment(rows)
			if e != nil {
				t.Fatal(e)
			}
			out = append(out, a)
		}
		return out
	}
	wantPick := func(tomb PublicationTombstone, to string) {
		t.Helper()
		got := picks(tomb)
		if tomb.CollectorNodeID != to || len(got) != 1 || got[0].OperationID != tomb.OperationID || got[0].FromNodeID != "node-a" || got[0].ToNodeID != to || got[0].Disposition != CollectionSourceNotCollector || got[0].CollectionStarted || got[0].RequestedBy != "operator" {
			t.Fatalf("pick of %s: %+v %+v", to, tomb, got)
		}
	}

	// No eligible node: the source stays and nothing is recorded.
	tomb := tombstone(p1)
	if tomb.CollectorNodeID != "node-a" || len(picks(tomb)) != 0 {
		t.Fatal("no holder", tomb)
	}
	expireGrace(t, db, ctx, p1.ID)
	report(certA) // the report reasons come first
	if v, _ := s.GetPublicationTombstone(ctx, "operator", "project", p1.ID); v.StrandedReason != StrandedNoCollectorHolder {
		t.Fatal("stranded", v.StrandedReason)
	}
	undo(p1)
	// Holders that have not reported collector are not eligible.
	grant("node-b")
	c3 := grant("node-c")
	if tomb = tombstone(p1); tomb.CollectorNodeID != "node-a" || len(picks(tomb)) != 0 {
		t.Fatal("holders without reports picked", tomb)
	}
	undo(p1)
	report(certB)
	report(certC)
	// Ties go to the lower node ID; load moves the next pick.
	tomb = tombstone(p1)
	wantPick(tomb, "node-b")
	tomb2 := tombstone(p2)
	wantPick(tomb2, "node-c")
	undo(p2)
	// A stale report is not eligible, whatever the load.
	if _, e := db.ExecContext(ctx, `UPDATE snapshot_publication_collector_reports SET reported_at=clock_timestamp()-interval '2 hours' WHERE node_id='node-c'`); e != nil {
		t.Fatal(e)
	}
	wantPick(tombstone(p2), "node-b")
	undo(p2)
	report(certC)
	// An eligible source stays the collector, unrecorded, whatever the load.
	grant("node-a")
	report(certA)
	if tomb2 = tombstone(p2); tomb2.CollectorNodeID != "node-a" || len(picks(tomb2)) != 0 {
		t.Fatal("eligible source replaced", tomb2)
	}
	// A source holder with a stale report is replaced.
	undo(p2)
	if _, e := db.ExecContext(ctx, `UPDATE snapshot_publication_collector_reports SET reported_at=clock_timestamp()-interval '2 hours' WHERE node_id='node-a'`); e != nil {
		t.Fatal(e)
	}
	tomb2 = tombstone(p2)
	wantPick(tomb2, "node-c")
	// A withdrawn collector row, or a publisher row, is not a collector
	// holder, although node-c still reports collector and carries less load.
	undo(p2)
	if _, _, e := s.RevokePublicationCredentialHolder(ctx, "admin", c3.ID); e != nil {
		t.Fatal(e)
	}
	grantRole("node-c", PublicationRolePublisher)
	report(certC)
	wantPick(tombstone(p2), "node-b")
	// A holder outside the project's pool is not eligible.
	undo(p2)
	if _, e := db.ExecContext(ctx, `UPDATE nodes SET pool='other' WHERE id='node-b'`); e != nil {
		t.Fatal(e)
	}
	if tomb2 = tombstone(p2); tomb2.CollectorNodeID != "node-a" || len(picks(tomb2)) != 0 {
		t.Fatal("holder outside the pool picked", tomb2)
	}
	undo(p2)
	if _, e := db.ExecContext(ctx, `UPDATE nodes SET pool='lab' WHERE id='node-b'`); e != nil {
		t.Fatal(e)
	}
	// The picked collector is handed the collection once due.
	expireGrace(t, db, ctx, p1.ID)
	got, e := s.NextPublicationCollectionSinglePageWithRole(ctx, certB, backend, &backend, PublicationRoleCollector)
	if e != nil || got == nil || got.PublicationID != p1.ID || got.NodeID != "node-b" {
		t.Fatal("picked collector", got, e)
	}
	if v, _ := s.GetPublicationTombstone(ctx, "operator", "project", p1.ID); v.CollectorNodeID != "node-b" || v.NodeID != "node-a" {
		t.Fatalf("retention view %+v", v)
	}
	// A revoked node's live row (a fenced restore revokes without
	// withdrawing) is not eligible.
	revokeNode(t, db, ctx, "node-b")
	if tomb2 = tombstone(p2); tomb2.CollectorNodeID != "node-a" || len(picks(tomb2)) != 0 {
		t.Fatal("revoked holder picked", tomb2)
	}
}

// SNP-06/SNP-13 S4: the initial pick takes node rows before holder rows, as
// node revocation does (node FOR UPDATE, then its holder rows). A delete that
// locked the source's holder row first and then needed the node row for the
// tombstone's foreign keys deadlocked with a concurrent revocation (#944
// review).
func TestPublicationCollectorHoldersPickVersusNodeRevoke(t *testing.T) {
	s, db, ctx, certA, c := snapshotFixture(t, true, true)
	if e := s.ConfigurePublicationQuota(ctx, "admin", "project", PublicationQuota{RemoteMiB: 2048, PendingLimit: 8}); e != nil {
		t.Fatal(e)
	}
	backend := PublicationBackend{ID: "lab-store", ConfigSHA256: strings.Repeat("a", 64), Scope: "local", Enabled: true}
	p := releasedPublication(t, s, ctx, certA, snapshotReady(t, s, ctx, certA, c, "pick-revoke"), backend, "publish-1")
	certB := reassignmentFixture(t, db, ctx)
	if e := s.SetPublicationCollectorHolders(PublicationCollectorHoldersEnforce); e != nil {
		t.Fatal(e)
	}
	for _, n := range []string{"node-a", "node-b"} {
		if _, _, e := s.GrantPublicationCredentialHolder(ctx, "admin", n, backend, PublicationRoleCollector); e != nil {
			t.Fatal(e)
		}
	}
	if _, e := s.NextPublicationCollectionSinglePageWithRole(ctx, certA, backend, &backend, PublicationRoleCollector); e != nil {
		t.Fatal(e)
	}
	if _, e := s.NextPublicationCollectionSinglePageWithRole(ctx, certB, backend, &backend, PublicationRoleCollector); e != nil {
		t.Fatal(e)
	}
	// The revocation: node row FOR UPDATE first, as enrollment.RevokeWithReason.
	rev, e := db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer rev.Rollback()
	if _, e = rev.ExecContext(ctx, `SELECT 1 FROM nodes WHERE id='node-a' FOR UPDATE`); e != nil {
		t.Fatal(e)
	}
	type res struct {
		t PublicationTombstone
		e error
	}
	done := make(chan res, 1)
	go func() {
		tomb, _, e := s.TombstonePublication(ctx, "operator", "project", p.ID, "delete-revoke", time.Hour)
		done <- res{tomb, e}
	}()
	// Wait until the delete waits on a lock.
	for i := 0; ; i++ {
		var waiting int
		if e = db.QueryRowContext(ctx, `SELECT count(*) FROM pg_stat_activity WHERE wait_event_type='Lock' AND datname=current_database()`).Scan(&waiting); e != nil {
			t.Fatal(e)
		}
		if waiting > 0 {
			break
		}
		if i > 200 {
			t.Fatal("delete never waited")
		}
		time.Sleep(25 * time.Millisecond)
	}
	if _, e = rev.ExecContext(ctx, `UPDATE nodes SET state='Revoked',revoked_at=clock_timestamp() WHERE id='node-a'`); e != nil {
		t.Fatal("revoke node", e)
	}
	_, revErr := rev.ExecContext(ctx, `UPDATE snapshot_publication_credential_holders SET revoked_by='admin',revoked_at=clock_timestamp() WHERE node_id='node-a' AND revoked_at IS NULL`)
	if revErr == nil {
		revErr = rev.Commit()
	}
	r := <-done
	t.Logf("revoke err=%v; delete err=%v collector=%q", revErr, r.e, r.t.CollectorNodeID)
	if revErr != nil || r.e != nil {
		t.Fatalf("lock-order failure: revoke=%v delete=%v", revErr, r.e)
	}
	if r.t.CollectorNodeID != "node-b" {
		t.Fatalf("collector %q, want node-b (source revoked)", r.t.CollectorNodeID)
	}
}
