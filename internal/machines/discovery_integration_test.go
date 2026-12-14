//go:build integration

package machines

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestTemplateDiscoveryUsesCurrentProjectAuthorityAndCatalog(t *testing.T) {
	s, db, ctx, policy := admissionFixture(t)
	spec := TemplateSpec{Name: "supported", Pool: "lab", ArtifactPolicyID: policy, VCPUs: 1, MemoryMiB: 256, OverheadMiB: 512, DiskMiB: 256, SnapshotMiB: 512}
	t1, _, e := s.RegisterTemplate(ctx, "admin", "catalog-1", spec)
	if e != nil {
		t.Fatal(e)
	}
	spec.NetworkMode = "restricted_ipv4_egress"
	t2, _, e := s.RegisterTemplate(ctx, "admin", "catalog-2", spec)
	if e != nil {
		t.Fatal(e)
	}
	spec.VCPUs = 2
	if _, _, e = s.RegisterTemplate(ctx, "admin", "unsupported", spec); e != nil {
		t.Fatal(e)
	}
	// A matching-sized template in a different quota pool is not discoverable.
	foreignPolicy := strings.Repeat("f", 32)
	if _, e = db.ExecContext(ctx, `INSERT INTO node_artifact_policies(id,issuer_user_id,request_key,pool,manifest,manifest_sha256) SELECT $1,'admin',$1,'other',manifest,manifest_sha256 FROM node_artifact_policies WHERE id=$2`, foreignPolicy, policy); e != nil {
		t.Fatal(e)
	}
	spec.VCPUs = 1
	spec.Pool = "other"
	spec.ArtifactPolicyID = foreignPolicy
	if _, _, e = s.RegisterTemplate(ctx, "admin", "foreign-template", spec); e != nil {
		t.Fatal(e)
	}
	for _, actor := range []string{"foreign", "admin"} {
		if _, e = s.DiscoverTemplates(ctx, actor, "project"); !errors.Is(e, ErrUnauthorized) {
			t.Fatal("outsider/admin fallback", actor, e)
		}
	}
	viewer, e := s.DiscoverTemplates(ctx, "viewer", "project")
	if e != nil || viewer.CanManage || len(viewer.Templates) != 2 {
		t.Fatal(viewer, e)
	}
	if viewer.Templates[0].ID != t1.ID && viewer.Templates[0].ID != t2.ID {
		t.Fatal(viewer)
	}
	operator, e := s.DiscoverTemplates(ctx, "operator", "project")
	if e != nil || !operator.CanManage || len(operator.Templates) != 2 {
		t.Fatal(operator, e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE project_memberships SET role='viewer' WHERE project_id='project' AND user_id='operator'`); e != nil {
		t.Fatal(e)
	}
	operator, e = s.DiscoverTemplates(ctx, "operator", "project")
	if e != nil || operator.CanManage {
		t.Fatal("stale mutation authority", operator, e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE node_artifact_policies SET revoked_at=clock_timestamp() WHERE id=$1`, policy); e != nil {
		t.Fatal(e)
	}
	viewer, e = s.DiscoverTemplates(ctx, "viewer", "project")
	if e != nil || len(viewer.Templates) != 0 || viewer.Templates == nil {
		t.Fatal("revoked policy visible", viewer, e)
	}
	if _, e = db.ExecContext(ctx, `DELETE FROM project_quotas WHERE project_id='project'`); e != nil {
		t.Fatal(e)
	}
	viewer, e = s.DiscoverTemplates(ctx, "viewer", "project")
	if e != nil || len(viewer.Templates) != 0 || viewer.Templates == nil {
		t.Fatal("unconfigured quota", viewer, e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE auth_users SET disabled_at=clock_timestamp() WHERE id='viewer'`); e != nil {
		t.Fatal(e)
	}
	if _, e = s.DiscoverTemplates(ctx, "viewer", "project"); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("disabled viewer", e)
	}
}
func TestTemplateDiscoveryBoundFailsWithoutPartialCatalog(t *testing.T) {
	s, db, ctx, policy := admissionFixture(t)
	spec := TemplateSpec{Name: "supported", Pool: "lab", ArtifactPolicyID: policy, VCPUs: 1, MemoryMiB: 256, OverheadMiB: 512, DiskMiB: 256, SnapshotMiB: 512}
	original, _, e := s.RegisterTemplate(ctx, "admin", "catalog-bound", spec)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `INSERT INTO machine_templates(id,issuer_user_id,request_key,request_sha256,name,pool,artifact_policy_id,vcpus,memory_mib,overhead_mib,disk_mib,snapshot_mib,network_mode) SELECT 'catalog-'||n,'admin','catalog-copy-'||n,request_sha256,name,pool,artifact_policy_id,vcpus,memory_mib,overhead_mib,disk_mib,snapshot_mib,network_mode FROM machine_templates CROSS JOIN generate_series(1,1000) n WHERE id=$1`, original.ID); e != nil {
		t.Fatal(e)
	}
	result, e := s.DiscoverTemplates(ctx, "operator", "project")
	if !errors.Is(e, ErrConflict) || len(result.Templates) != 0 {
		t.Fatal("oversized catalog partially exposed", len(result.Templates), e)
	}
}

func TestTemplateDiscoveryCommitConfirmation(t *testing.T) {
	s, db, ctx, policy := admissionFixture(t)
	spec := TemplateSpec{Name: "supported", Pool: "lab", ArtifactPolicyID: policy, VCPUs: 1, MemoryMiB: 256, OverheadMiB: 512, DiskMiB: 256, SnapshotMiB: 512}
	register := func(store *Store) (Template, bool, error) {
		return store.RegisterTemplate(ctx, "admin", "catalog", spec)
	}
	initial := auditCount(t, ctx, db)
	var id string
	for _, commit := range []bool{false, true, true} {
		got, replay, err := register(unconfirmedRelease(t, ctx, s, commit))
		if !errors.Is(err, errReleaseCommit) || replay || !reflect.ValueOf(got).IsZero() {
			t.Errorf("commit=%v registration replay=%v err=%v", commit, replay, err)
		}
		var stored string
		err = db.QueryRowContext(ctx, `SELECT COALESCE((SELECT id FROM machine_templates WHERE issuer_user_id='admin' AND request_key='catalog'),'')`).Scan(&stored)
		want := initial
		if commit {
			want++
		}
		if err != nil || (stored != "") != commit || (id != "" && id != stored) || auditCount(t, ctx, db) != want {
			t.Fatal("registration", stored, err)
		}
		id = stored
	}
	registered, replay, err := register(s)
	if err != nil || !replay || registered.ID != id || auditCount(t, ctx, db) != initial+1 {
		t.Fatal("confirmed registration retry", err)
	}
	assertEmpty := func(view TemplateDiscovery, err error) {
		t.Helper()
		if err == nil || view.CanManage || len(view.Templates) != 0 {
			t.Errorf("unconfirmed catalog templates=%d manage=%v err=%v", len(view.Templates), view.CanManage, err)
		}
	}
	check := func(want int) {
		t.Helper()
		for _, commit := range []bool{false, true} {
			got, err := unconfirmedRelease(t, ctx, s, commit).DiscoverTemplates(ctx, "operator", "project")
			if !errors.Is(err, errReleaseCommit) {
				t.Fatal(err)
			}
			assertEmpty(got, err)
		}
		view, err := s.DiscoverTemplates(ctx, "operator", "project")
		if err != nil || !view.CanManage || view.Templates == nil || len(view.Templates) != want || (want == 1 && view.Templates[0].ID != id) {
			t.Fatal("confirmed catalog", view, err)
		}
	}
	check(1)
	// Interrupt discovery after the role lookup in this fixture's schema.
	if _, err = db.ExecContext(ctx, "ALTER TABLE machine_templates RENAME TO unavailable_templates"); err != nil {
		t.Fatal(err)
	}
	assertEmpty(s.DiscoverTemplates(ctx, "operator", "project"))
	if _, err = db.ExecContext(ctx, "ALTER TABLE unavailable_templates RENAME TO machine_templates"); err != nil {
		t.Fatal(err)
	}
	if _, err = db.ExecContext(ctx, `DELETE FROM project_quotas WHERE project_id='project'`); err != nil {
		t.Fatal(err)
	}
	check(0)
	if _, err = db.ExecContext(ctx, `UPDATE project_memberships SET role='viewer' WHERE project_id='project' AND user_id='operator'`); err != nil {
		t.Fatal(err)
	}
	view, err := s.DiscoverTemplates(ctx, "operator", "project")
	if err != nil || view.CanManage || view.Templates == nil || len(view.Templates) != 0 {
		t.Fatal("stale management authority", err)
	}
}
