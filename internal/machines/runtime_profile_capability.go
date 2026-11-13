package machines

import (
	"context"
	"database/sql"
)

// Caller holds the node lock and separately checks current readiness. Capability
// is an authenticated observation, never a replacement for qualification.
func qualifiedRuntimeProfile(ctx context.Context, tx *sql.Tx, node string, spec TemplateSpec) error {
	if spec.RuntimeProfile == nil {
		return nil
	}
	if !spec.QualifiedRuntimeProfile() {
		return ErrNoCapacity
	}
	var supported bool
	e := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM nodes n JOIN node_qualifications q ON q.id=n.qualification_id WHERE n.id=$1 AND n.reported_generation=q.generation_sha256 AND n.capabilities->>'runtime_profiles_generation_sha256'=n.reported_generation AND jsonb_typeof(n.capabilities->'runtime_profiles')='array' AND n.capabilities->'runtime_profiles' @> jsonb_build_array($2::text))`, node, spec.RuntimeProfileSHA256).Scan(&supported)
	if e != nil {
		return e
	}
	if !supported {
		return ErrNoCapacity
	}
	return nil
}
