//go:build integration

package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"github.com/shapehost/shapebox/internal/qualificationtest"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// otherProjectPublication drives one snapshot of a new machine in project
// through admission, verification and helper release on node-a, with the
// control plane configured with backend.
func otherProjectPublication(t *testing.T, s *Store, db *sql.DB, ctx context.Context, cert *x509.Certificate, project, name string, backend PublicationBackend, manifest string) SnapshotPublication {
	t.Helper()
	var template string
	if e := db.QueryRowContext(ctx, `SELECT id FROM machine_templates ORDER BY id LIMIT 1`).Scan(&template); e != nil {
		t.Fatal(e)
	}
	m, _, e := s.Create(ctx, "operator", project, name, template)
	if e != nil {
		t.Fatal(e)
	}
	c, e := s.NextCommand(ctx, cert)
	if e != nil || c == nil || c.MachineID != m.ID {
		t.Fatal("start command", c, e)
	}
	if _, e = s.AckCommand(ctx, cert, c.OperationID, c.SHA256()); e != nil {
		t.Fatal(e)
	}
	snapshotStopFixture(t, s, ctx, cert, c, "operator", project, true)
	r, _, e := s.CreateSnapshot(ctx, "operator", project, c.MachineID, name+"-snapshot")
	if e != nil {
		t.Fatal(e)
	}
	sm := hostruntime.SnapshotManifest{Version: 1, Command: r.Command, Consistency: "offline", Durability: "local_ready", Root: hostruntime.SnapshotDisk{Bytes: 128 << 20, SHA256: strings.Repeat("a", 64)}, Data: hostruntime.SnapshotDisk{Bytes: 128 << 20, SHA256: strings.Repeat("b", 64)}, CreatedAt: r.Command.IssuedAt.Add(time.Millisecond)}
	result := hostruntime.SnapshotResult{Version: 1, OperationID: r.CreateOperationID, CommandSHA256: r.Command.SHA256(), SnapshotID: r.ID, State: "ready", Manifest: &sm, ManifestSHA256: sm.SHA256()}
	if _, _, e = s.CompleteSnapshot(ctx, cert, result); e != nil {
		t.Fatal(e)
	}
	wantCompletion(t, ctx, db, "snapshot.create", r.ID, r.CreateOperationID, c.NodeID)
	p, _, e := s.CreatePublication(ctx, "operator", project, r.ID, name+"-publish", backend)
	if e != nil {
		t.Fatal(e)
	}
	export, e := s.NextPublication(ctx, cert, backend)
	if e != nil || export == nil || export.PublicationID != p.ID {
		t.Fatal("dispatch", export, e)
	}
	completion, _, e := s.CompletePublication(ctx, cert, PublicationResult{Command: *export, ManifestSHA256: manifest})
	if e != nil {
		t.Fatal(e)
	}
	wantCompletion(t, ctx, db, "publication.create", p.ID, p.OperationID, c.NodeID)
	receipt := hostruntime.ExportStatus{Version: 1, Command: *export, CommandSHA256: export.SHA256(), State: "released", Decision: &completion.Decision}
	if _, _, e = s.CompletePublicationRelease(ctx, cert, receipt); e != nil {
		t.Fatal(e)
	}
	return p
}

// publicationProject lets the fixture operator run machines and publications
// in an existing project.
func publicationProject(t *testing.T, s *Store, db *sql.DB, ctx context.Context, project string) {
	t.Helper()
	if _, e := db.ExecContext(ctx, `INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,'operator','operator')`, project); e != nil {
		t.Fatal(e)
	}
	if e := s.ConfigureQuota(ctx, "admin", project, Quota{Pool: "lab", Machines: 20, VCPUs: 100, MemoryMiB: 100000, DiskMiB: 100000}); e != nil {
		t.Fatal(e)
	}
	if e := s.ConfigurePublicationQuota(ctx, "admin", project, PublicationQuota{RemoteMiB: 2048, PendingLimit: 8}); e != nil {
		t.Fatal(e)
	}
}

type tombstoneSnapshot struct {
	reason  sql.NullString
	next    time.Time
	started bool
	held    bool
}

func tombstoneState(t *testing.T, db *sql.DB, ctx context.Context, publication string) tombstoneSnapshot {
	t.Helper()
	var v tombstoneSnapshot
	if e := db.QueryRowContext(ctx, `SELECT t.deferred_reason,t.next_check_at,t.collection_started_at IS NOT NULL,r.remote_released_at IS NULL FROM snapshot_publication_tombstones t JOIN snapshot_publication_reservations r ON r.publication_id=t.publication_id WHERE t.publication_id=$1 AND t.revoked_at IS NULL`, publication).Scan(&v.reason, &v.next, &v.started, &v.held); e != nil {
		t.Fatal(e)
	}
	return v
}

// SNP-09: a due tombstone whose destination identity the collector does not
// report is not selected, so it cannot starve later collections assigned to
// the same node, whether or not its collection already started. Skipping it
// records nothing and releases nothing.
func TestPublicationCollectionIdentityMismatchDoesNotStarveCollector(t *testing.T) {
	s, db, ctx, cert, _, p, backendA := publicationRestoreFixture(t)
	if e := s.ConfigureCapacity(ctx, "admin", "node-a", Capacity{VCPUs: 10, MemoryMiB: 10000, DiskMiB: 10000}); e != nil {
		t.Fatal(e)
	}
	backendB := backendA
	backendB.ConfigSHA256 = strings.Repeat("b", 64)
	// backendC differs from A only in scope.
	backendC := backendA
	backendC.Scope = "independent_unqualified"
	// Each destination identity gets its own project, so no project-level
	// fence (foreign_backend, collection_active) defers the later tombstones.
	const other, third = "foreign-project", "scope-project"
	if _, e := db.ExecContext(ctx, `INSERT INTO projects(id,name) VALUES($1,'Scope')`, third); e != nil {
		t.Fatal(e)
	}
	for _, project := range []string{other, third} {
		publicationProject(t, s, db, ctx, project)
	}
	q := otherProjectPublication(t, s, db, ctx, cert, other, "other-a", backendB, strings.Repeat("7", 64))
	q2 := otherProjectPublication(t, s, db, ctx, cert, third, "other-b", backendC, strings.Repeat("8", 64))
	for _, tomb := range []struct{ project, id, key string }{{"project", p.ID, "delete-p"}, {other, q.ID, "delete-q"}} {
		if _, _, e := s.TombstonePublication(ctx, "operator", tomb.project, tomb.id, tomb.key, time.Hour); e != nil {
			t.Fatal(e)
		}
		expireGrace(t, db, ctx, tomb.id)
	}
	// p is due first: it was tombstoned first, and expireGrace makes each
	// tombstone due at its tombstoning time.
	if p1, q1 := tombstoneState(t, db, ctx, p.ID), tombstoneState(t, db, ctx, q.ID); !p1.next.Before(q1.next) {
		t.Fatal("fixture order", p1.next, q1.next)
	}
	before := tombstoneState(t, db, ctx, p.ID)

	// The node and control plane now use destination identity B.
	c, e := s.NextPublicationCollectionFor(ctx, cert, backendB, &backendB)
	if e != nil || c == nil || c.PublicationID != q.ID {
		t.Fatal("collection starved behind an identity-mismatched tombstone", c, e)
	}
	if after := tombstoneState(t, db, ctx, p.ID); after != before {
		t.Fatalf("skipped tombstone changed: %+v -> %+v", before, after)
	}
	if _, _, e = s.CompletePublicationCollection(ctx, cert, completedReport(*c)); e != nil {
		t.Fatal(e)
	}
	if next, e := s.NextPublicationCollectionFor(ctx, cert, backendB, &backendB); e != nil || next != nil {
		t.Fatal("mismatched tombstone handed out", next, e)
	}
	if after := tombstoneState(t, db, ctx, p.ID); after != before {
		t.Fatalf("skipped tombstone changed: %+v -> %+v", before, after)
	}

	// Reporting p's identity again collects it: the skip is per request.
	started, e := s.NextPublicationCollectionFor(ctx, cert, backendA, &backendA)
	if e != nil || started == nil || started.PublicationID != p.ID {
		t.Fatal("matching identity", started, e)
	}
	expireLease(t, db, ctx, p.ID)
	// A started collection sorts first and ignores next_check_at; with an
	// identity that differs only in scope it must not starve q2 either.
	if _, _, e = s.TombstonePublication(ctx, "operator", third, q2.ID, "delete-q2", time.Hour); e != nil {
		t.Fatal(e)
	}
	expireGrace(t, db, ctx, q2.ID)
	startedBefore := tombstoneState(t, db, ctx, p.ID)
	c2, e := s.NextPublicationCollectionFor(ctx, cert, backendC, &backendC)
	if e != nil || c2 == nil || c2.PublicationID != q2.ID {
		t.Fatal("collection starved behind a started identity-mismatched collection", c2, e)
	}
	if after := tombstoneState(t, db, ctx, p.ID); after != startedBefore || !after.started || !after.held {
		t.Fatalf("started tombstone changed: %+v -> %+v", startedBefore, after)
	}
	if _, _, e = s.CompletePublicationCollection(ctx, cert, completedReport(*c2)); e != nil {
		t.Fatal(e)
	}
	// And with one that differs only in backend ID. q is collected, so its
	// identity no longer fences other's new publication.
	backendD := backendA
	backendD.ID = "lab-store-d"
	q3 := otherProjectPublication(t, s, db, ctx, cert, other, "other-c", backendD, strings.Repeat("9", 64))
	if _, _, e = s.TombstonePublication(ctx, "operator", other, q3.ID, "delete-q3", time.Hour); e != nil {
		t.Fatal(e)
	}
	expireGrace(t, db, ctx, q3.ID)
	c3, e := s.NextPublicationCollectionFor(ctx, cert, backendD, &backendD)
	if e != nil || c3 == nil || c3.PublicationID != q3.ID {
		t.Fatal("collection starved behind a started collection of another backend ID", c3, e)
	}
	if after := tombstoneState(t, db, ctx, p.ID); after != startedBefore {
		t.Fatalf("started tombstone changed: %+v -> %+v", startedBefore, after)
	}
	if _, _, e = s.CompletePublicationCollection(ctx, cert, completedReport(*c3)); e != nil {
		t.Fatal(e)
	}
	// The started collection resumes with its own identity and plan.
	resumed, e := s.NextPublicationCollectionFor(ctx, cert, backendA, &backendA)
	if e != nil || resumed == nil || resumed.PublicationID != p.ID || resumed.PlanSHA256 != started.PlanSHA256 {
		t.Fatal("started collection did not resume", resumed, e)
	}
	if done, _, e := s.CompletePublicationCollection(ctx, cert, completedReport(*resumed)); e != nil || done.CollectedAt == nil || remoteHeld(t, db, ctx, p.ID) {
		t.Fatal("completion", done, e)
	}
}

// A collector that reports no identity is selected only for tombstones of
// its own source publications. A tombstone reassigned to it from another
// source node is skipped, and does not starve its own.
func TestPublicationCollectionUnreportedReassignmentDoesNotStarveCollector(t *testing.T) {
	s, db, ctx, _, _, p, backend := publicationRestoreFixture(t)
	certB := reassignmentFixture(t, db, ctx)
	// node-b gets the fleet-owner qualification profile node-a has, and
	// capacity; node-a is briefly unschedulable so the next machine lands on
	// node-b.
	requalify(t, ctx, db, "node-b", qualificationtest.Requalification{Receipt: `jsonb_set(q.receipt,'{host_generation,profile_sha256}',to_jsonb(repeat('7',64)))`})

	if e := s.ConfigureCapacity(ctx, "admin", "node-b", Capacity{VCPUs: 4, MemoryMiB: 4096, DiskMiB: 4096}); e != nil {
		t.Fatal(e)
	}
	if _, e := db.ExecContext(ctx, `UPDATE nodes SET last_heartbeat_at=clock_timestamp()-interval '1 hour' WHERE id='node-a'`); e != nil {
		t.Fatal(e)
	}
	r := otherProjectPublication(t, s, db, ctx, certB, "project", "on-b", backend, strings.Repeat("7", 64))
	if _, e := db.ExecContext(ctx, `UPDATE nodes SET last_heartbeat_at=clock_timestamp() WHERE id='node-a'`); e != nil {
		t.Fatal(e)
	}
	for _, id := range []string{p.ID, r.ID} {
		if _, _, e := s.TombstonePublication(ctx, "operator", "project", id, "delete-"+id, time.Hour); e != nil {
			t.Fatal(e)
		}
		expireGrace(t, db, ctx, id)
	}
	if _, _, e := s.ReassignPublicationCollection(ctx, "admin", "project", p.ID, "to-b", "node-b", CollectionSourceDeclaredLost, backend); e != nil {
		t.Fatal(e)
	}
	if p1, r1 := tombstoneState(t, db, ctx, p.ID), tombstoneState(t, db, ctx, r.ID); !p1.next.Before(r1.next) {
		t.Fatal("fixture order", p1.next, r1.next)
	}
	before := tombstoneState(t, db, ctx, p.ID)
	c, e := s.NextPublicationCollectionFor(ctx, certB, backend, nil)
	if e != nil || c == nil || c.PublicationID != r.ID || c.NodeID != "node-b" {
		t.Fatal("own collection starved behind an unproven reassigned tombstone", c, e)
	}
	if after := tombstoneState(t, db, ctx, p.ID); after != before {
		t.Fatalf("skipped tombstone changed: %+v -> %+v", before, after)
	}
	if _, _, e = s.CompletePublicationCollection(ctx, certB, completedReport(*c)); e != nil {
		t.Fatal(e)
	}
	if next, e := s.NextPublicationCollectionFor(ctx, certB, backend, nil); e != nil || next != nil {
		t.Fatal("unproven reassigned collector handed work", next, e)
	}
	// Reporting the identity proves reach; the reassigned tombstone is collected.
	moved, e := s.NextPublicationCollectionFor(ctx, certB, backend, &backend)
	if e != nil || moved == nil || moved.PublicationID != p.ID {
		t.Fatal("reported identity", moved, e)
	}
}

// A reported identity no publication can carry gets no work and no error,
// as the locked re-check answers it, even with bytes PostgreSQL text refuses.
// The due tombstone is unchanged and a valid report still collects it.
func TestPublicationCollectionInvalidReportedIdentityGetsNoWork(t *testing.T) {
	s, db, ctx, cert, _, p, backend := publicationRestoreFixture(t)
	if _, _, e := s.TombstonePublication(ctx, "operator", "project", p.ID, "delete-p", time.Hour); e != nil {
		t.Fatal(e)
	}
	expireGrace(t, db, ctx, p.ID)
	before := tombstoneState(t, db, ctx, p.ID)
	nul := backend
	nul.ID = backend.ID[:1] + "\x00" + backend.ID[1:]
	upper := backend
	upper.ConfigSHA256 = strings.ToUpper(backend.ConfigSHA256)
	scope := backend
	scope.Scope = "remote"
	for name, bad := range map[string]PublicationBackend{"nul id": nul, "upper config": upper, "unknown scope": scope, "empty": {}} {
		if c, e := s.NextPublicationCollectionFor(ctx, cert, backend, &bad); e != nil || c != nil {
			t.Fatal(name, c, e)
		}
		if page, e := s.NextPublicationCollectionPage(ctx, cert, backend, &bad); e != nil || page != nil {
			t.Fatal(name, "paged", page, e)
		}
	}
	if after := tombstoneState(t, db, ctx, p.ID); after != before {
		t.Fatalf("tombstone changed: %+v -> %+v", before, after)
	}
	if c, e := s.NextPublicationCollectionFor(ctx, cert, backend, &backend); e != nil || c == nil || c.PublicationID != p.ID {
		t.Fatal("valid identity", c, e)
	}
}

// A revoked (undone) tombstone that is past its grace and due before a live
// one is never selected: under LIMIT 1 it would end every request with no
// work, as an identity mismatch did (SNP-09).
func TestPublicationCollectionRevokedTombstoneDoesNotStarveCollector(t *testing.T) {
	s, db, ctx, cert, _, p, backend := publicationRestoreFixture(t)
	if e := s.ConfigureCapacity(ctx, "admin", "node-a", Capacity{VCPUs: 10, MemoryMiB: 10000, DiskMiB: 10000}); e != nil {
		t.Fatal(e)
	}
	q := otherProjectPublication(t, s, db, ctx, cert, "project", "second", backend, strings.Repeat("7", 64))
	if _, _, e := s.TombstonePublication(ctx, "operator", "project", p.ID, "delete-p", time.Hour); e != nil {
		t.Fatal(e)
	}
	if _, _, e := s.RevokePublicationTombstone(ctx, "operator", "project", p.ID, "undo-p"); e != nil {
		t.Fatal(e)
	}
	if _, e := db.ExecContext(ctx, `UPDATE snapshot_publication_tombstones SET grace_until=tombstoned_at,next_check_at=tombstoned_at WHERE publication_id=$1 AND revoked_at IS NOT NULL`, p.ID); e != nil {
		t.Fatal(e)
	}
	if _, _, e := s.TombstonePublication(ctx, "operator", "project", q.ID, "delete-q", time.Hour); e != nil {
		t.Fatal(e)
	}
	expireGrace(t, db, ctx, q.ID)
	var first string
	if e := db.QueryRowContext(ctx, `SELECT publication_id FROM snapshot_publication_tombstones WHERE collector_node_id='node-a' AND collected_at IS NULL ORDER BY next_check_at,publication_id LIMIT 1`).Scan(&first); e != nil || first != p.ID {
		t.Fatal("fixture order", first, e)
	}
	c, e := s.NextPublicationCollectionFor(ctx, cert, backend, &backend)
	if e != nil || c == nil || c.PublicationID != q.ID {
		t.Fatal("collection starved behind a revoked tombstone", c, e)
	}
}
