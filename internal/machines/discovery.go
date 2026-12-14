package machines

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/runtimeprofile"
)

type TemplateDiscovery struct {
	Templates []Template `json:"templates"`
	CanManage bool       `json:"can_manage"`
}

// DiscoverTemplates returns compatible catalog entries, not a promise that a
// node currently has capacity. Mutation authority is rechecked on each request.
func (s *Store) DiscoverTemplates(ctx context.Context, actor, project string) (TemplateDiscovery, error) {
	out := TemplateDiscovery{Templates: []Template{}}
	if !text(actor, 128) || !text(project, 128) {
		return out, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return out, e
	}
	defer tx.Rollback()
	if e = member(ctx, tx, actor, project, false); e != nil {
		return out, e
	}
	var role string
	if e = tx.QueryRowContext(ctx, `SELECT role FROM project_memberships WHERE project_id=$1 AND user_id=$2`, project, actor).Scan(&role); e != nil {
		return out, e
	}
	out.CanManage = role == "owner" || role == "admin" || role == "operator"
	var pool string
	e = tx.QueryRowContext(ctx, `SELECT pool FROM project_quotas WHERE project_id=$1 FOR SHARE`, project).Scan(&pool)
	if errors.Is(e, sql.ErrNoRows) {
		return confirmedResult(out, tx.Commit())
	}
	if e != nil {
		return TemplateDiscovery{}, e
	}
	legacyJSON, _ := json.Marshal(runtimeprofile.Legacy())
	rows, e := tx.QueryContext(ctx, `SELECT `+templateColumns+` FROM machine_templates WHERE pool=$1
 AND network_mode IN ('','restricted_ipv4_egress')
 AND EXISTS(SELECT 1 FROM node_artifact_policies p WHERE p.id=artifact_policy_id AND p.pool=$1 AND p.revoked_at IS NULL)
 AND ((runtime_profile IS NULL AND vcpus=1 AND memory_mib=256 AND overhead_mib=512 AND disk_mib=256 AND snapshot_mib=512)
 OR (runtime_profile IS NOT NULL AND EXISTS(
 SELECT 1 FROM nodes n JOIN node_inventory v ON v.id=n.id JOIN node_qualifications q ON q.id=n.qualification_id JOIN node_artifact_policies p ON p.id=machine_templates.artifact_policy_id
 WHERE n.pool=machine_templates.pool AND v.state='Ready' AND v.readiness_scope='linux_microvm'
 AND n.reported_generation=q.generation_sha256
 AND q.receipt->'host_generation'->'artifacts'=p.manifest
 AND COALESCE(q.receipt->'host_generation'->'runtime_profile',$3::jsonb)=machine_templates.runtime_profile
 AND COALESCE(q.receipt->'host_generation'->>'runtime_profile_sha256',$2)=machine_templates.runtime_profile_sha256
 AND n.capabilities->>'runtime_profiles_generation_sha256'=n.reported_generation
 AND jsonb_typeof(n.capabilities->'runtime_profiles')='array'
 AND n.capabilities->'runtime_profiles' @> jsonb_build_array(machine_templates.runtime_profile_sha256)
 ))) ORDER BY name,id LIMIT 1001`, pool, runtimeprofile.Legacy().SHA256(), string(legacyJSON))
	if e != nil {
		return TemplateDiscovery{}, e
	}
	for rows.Next() {
		t, e := scanTemplate(rows)
		if e != nil {
			rows.Close()
			return TemplateDiscovery{}, e
		}
		if t.Spec.QualifiedRuntimeProfile() {
			out.Templates = append(out.Templates, t)
		}
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return TemplateDiscovery{}, e
	}
	if len(out.Templates) > 1000 {
		return TemplateDiscovery{Templates: []Template{}}, ErrConflict
	}
	for i := range out.Templates {
		t := &out.Templates[i]
		d := templateForkDisclosure(t.Spec)
		t.ForkDisclosure = &d
		if androidSpec(t.Spec) {
			t.Android = androidTemplateInfo()
			if e = tx.QueryRowContext(ctx, `SELECT manifest->>'kernel'=$2 FROM node_artifact_policies WHERE id=$1 AND revoked_at IS NULL`, t.Spec.ArtifactPolicyID, hostruntime.AndroidKernelSHA256).Scan(&t.AndroidActions); e != nil {
				return TemplateDiscovery{}, e
			}
		}
	}

	return confirmedResult(out, tx.Commit())
}
