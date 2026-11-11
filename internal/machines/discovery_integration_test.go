//go:build integration

package machines

import (
	"errors"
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
