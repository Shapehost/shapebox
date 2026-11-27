//go:build integration

package machines

import (
	"strings"
	"testing"
	"time"
)

// SEC-11 (control-plane records). Refusal of a foreign publication ID by
// every keyed project method is TestKeyedProjectMethodsCheckOwnershipBeforeIdempotency
// (SEC-58) and, per route, the HTTP authorization matrix. These tests cover
// the remaining record paths: a collection plan of project B for content
// identical to project A's, and a project B row whose recorded source names
// project A.

const crossProject = "foreign-project"

// Project B publishes the same content (same backend, same manifest digest)
// as project A. Collecting B's publication plans only B keys: its target is B,
// no protector is an A publication, and completing it leaves A's publication
// restorable with its remote reservation held.
func TestCrossProjectCollectionPlanNeverNamesForeignPublication(t *testing.T) {
	s, db, ctx, cert, _, p, backend := publicationRestoreFixture(t)
	if e := s.ConfigureCapacity(ctx, "admin", "node-a", Capacity{VCPUs: 10, MemoryMiB: 10000, DiskMiB: 10000}); e != nil {
		t.Fatal(e)
	}
	publicationProject(t, s, db, ctx, crossProject)
	q := otherProjectPublication(t, s, db, ctx, cert, crossProject, "twin-a", backend, strings.Repeat("e", 64))
	q2 := otherProjectPublication(t, s, db, ctx, cert, crossProject, "twin-b", backend, strings.Repeat("e", 64))
	if _, _, e := s.TombstonePublication(ctx, "operator", crossProject, q.ID, "delete-q", time.Hour); e != nil {
		t.Fatal(e)
	}
	expireGrace(t, db, ctx, q.ID)
	c, e := s.NextPublicationCollectionFor(ctx, cert, backend, &backend)
	if e != nil || c == nil || c.PublicationID != q.ID {
		t.Fatal("collection", c, e)
	}
	if c.ProjectID != crossProject || c.Plan.Target.Source.ProjectID != crossProject || len(c.Plan.Protectors) != 1 || c.Plan.Protectors[0].ID != q2.ID {
		t.Fatalf("plan crosses projects: %+v", c.Plan)
	}
	for _, ref := range c.Plan.Protectors {
		if ref.ID == p.ID || ref.Source.ProjectID != crossProject {
			t.Fatal("foreign protector", ref)
		}
	}
	if _, _, e = s.CompletePublicationCollection(ctx, cert, completedReport(*c)); e != nil {
		t.Fatal(e)
	}
	var tombstoned, released bool
	if e = db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM snapshot_publication_tombstones WHERE publication_id=$1), EXISTS(SELECT 1 FROM snapshot_publication_reservations WHERE publication_id=$1 AND remote_released_at IS NOT NULL)`, p.ID).Scan(&tombstoned, &released); e != nil {
		t.Fatal(e)
	}
	if tombstoned || released {
		t.Fatal("project A publication affected by project B collection", tombstoned, released)
	}
	got, e := s.GetPublication(ctx, "operator", "project", p.ID)
	if e != nil || got.State != p.State && got.State != "released" {
		t.Fatal("project A publication", got.State, e)
	}
	// No further collection is planned: nothing of A became due.
	if next, e := s.NextPublicationCollectionFor(ctx, cert, backend, &backend); e != nil || next != nil {
		t.Fatal("unexpected collection", next, e)
	}
}

// A project B row whose recorded source names project A (a corrupted or
// tampered record) would make B's restore read, and B's collection delete,
// under A's prefix. Every read of the row refuses instead, so nothing is
// planned, dispatched or restored from it.
func TestCrossProjectTamperedPublicationSourceRefused(t *testing.T) {
	s, db, ctx, cert, _, p, backend := publicationRestoreFixture(t)
	if e := s.ConfigureCapacity(ctx, "admin", "node-a", Capacity{VCPUs: 10, MemoryMiB: 10000, DiskMiB: 10000}); e != nil {
		t.Fatal(e)
	}
	publicationProject(t, s, db, ctx, crossProject)
	q := otherProjectPublication(t, s, db, ctx, cert, crossProject, "tampered", backend, strings.Repeat("e", 64))
	if _, e := db.ExecContext(ctx, `UPDATE snapshot_publications SET source_spec=jsonb_set(source_spec,'{ProjectID}','"project"') WHERE id=$1`, q.ID); e != nil {
		t.Fatal(e)
	}
	var operations, tombstones int
	count := func() (int, int) {
		var o, tb int
		if e := db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM operations), (SELECT count(*) FROM snapshot_publication_tombstones)`).Scan(&o, &tb); e != nil {
			t.Fatal(e)
		}
		return o, tb
	}
	operations, tombstones = count()
	if _, e := s.GetPublication(ctx, "operator", crossProject, q.ID); e == nil {
		t.Fatal("tampered row read")
	}
	if _, e := s.ListPublications(ctx, "operator", crossProject); e == nil {
		t.Fatal("tampered row listed")
	}
	if _, _, e := s.RestorePublication(ctx, "operator", crossProject, q.ID, "restore-tampered", backend); e == nil {
		t.Fatal("tampered row restored")
	}
	if _, _, e := s.TombstonePublication(ctx, "operator", crossProject, q.ID, "delete-tampered", time.Hour); e == nil {
		t.Fatal("tampered row tombstoned")
	}
	if o, tb := count(); o != operations || tb != tombstones {
		t.Fatal("refusal left durable state", operations, o, tombstones, tb)
	}
	// Project A is unaffected and still lists its own publication.
	listed, e := s.ListPublications(ctx, "operator", "project")
	if e != nil || len(listed) != 1 || listed[0].ID != p.ID {
		t.Fatal("project A listing", listed, e)
	}
	// A due tombstone of another B publication must not plan with the
	// tampered row as a protector: the plan fails closed instead.
	if _, e := db.ExecContext(ctx, `UPDATE snapshot_publications SET source_spec=jsonb_set(source_spec,'{ProjectID}','"`+crossProject+`"') WHERE id=$1`, q.ID); e != nil {
		t.Fatal(e)
	}
	r := otherProjectPublication(t, s, db, ctx, cert, crossProject, "victim", backend, strings.Repeat("e", 64))
	if _, _, e := s.TombstonePublication(ctx, "operator", crossProject, r.ID, "delete-r", time.Hour); e != nil {
		t.Fatal(e)
	}
	expireGrace(t, db, ctx, r.ID)
	if _, e := db.ExecContext(ctx, `UPDATE snapshot_publications SET source_spec=jsonb_set(source_spec,'{ProjectID}','"project"') WHERE id=$1`, q.ID); e != nil {
		t.Fatal(e)
	}
	if c, e := s.NextPublicationCollectionFor(ctx, cert, backend, &backend); e == nil && c != nil {
		for _, ref := range append(c.Plan.Protectors, c.Plan.Target) {
			if ref.Source.ProjectID != crossProject {
				t.Fatalf("plan names project %q", ref.Source.ProjectID)
			}
		}
		t.Fatal("collection planned over a tampered protector", c.Plan)
	}
	// The due target itself names project A: its deleted keys would be A's.
	// Nothing is planned from it either.
	for id, project := range map[string]string{q.ID: crossProject, r.ID: "project"} {
		if _, e := db.ExecContext(ctx, `UPDATE snapshot_publications SET source_spec=jsonb_set(source_spec,'{ProjectID}',to_jsonb($2::text)) WHERE id=$1`, id, project); e != nil {
			t.Fatal(e)
		}
	}
	if c, e := s.NextPublicationCollectionFor(ctx, cert, backend, &backend); e == nil && c != nil {
		t.Fatal("collection planned for a tampered target", c.ProjectID, c.Plan.Target.Source.ProjectID)
	}
}
