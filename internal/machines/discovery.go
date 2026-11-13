package machines

import (
	"context"
	"database/sql"
	"errors"
	"github.com/ccycv/agents-cloud/internal/runtimeprofile"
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
		return out, tx.Commit()
	}
	if e != nil {
		return out, e
	}
	rows, e := tx.QueryContext(ctx, `SELECT `+templateColumns+` FROM machine_templates WHERE pool=$1 AND vcpus=1 AND memory_mib=256 AND overhead_mib=512 AND disk_mib=256 AND snapshot_mib=512 AND (runtime_profile IS NULL OR runtime_profile_sha256=$2) AND network_mode IN ('','restricted_ipv4_egress') AND EXISTS(SELECT 1 FROM node_artifact_policies p WHERE p.id=artifact_policy_id AND p.pool=$1 AND p.revoked_at IS NULL) ORDER BY name,id LIMIT 1001`, pool, runtimeprofile.Legacy().SHA256())
	if e != nil {
		return out, e
	}
	for rows.Next() {
		t, e := scanTemplate(rows)
		if e != nil {
			rows.Close()
			return out, e
		}
		if t.Spec.QualifiedRuntimeProfile() {
			out.Templates = append(out.Templates, t)
		}
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return out, e
	}
	if len(out.Templates) > 1000 {
		return TemplateDiscovery{Templates: []Template{}}, ErrConflict
	}
	return out, tx.Commit()
}
