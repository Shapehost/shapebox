package machines

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// Qualification binds the single configured base shape and artifact tuple.
// The additional fleet capability is only an authenticated scheduling hint.
func qualifiedRuntimeProfile(ctx context.Context, tx *sql.Tx, node string, spec TemplateSpec) error {
	if e := qualifiedResourceCapacity(ctx, tx, node); e != nil {
		return e
	}
	if !spec.QualifiedRuntimeProfile() {
		return ErrNoCapacity
	}
	var raw []byte
	var capable bool
	e := tx.QueryRowContext(ctx, `SELECT q.receipt->'host_generation', (n.capabilities->>'runtime_profiles_generation_sha256'=n.reported_generation AND jsonb_typeof(n.capabilities->'runtime_profiles')='array' AND n.capabilities->'runtime_profiles' @> jsonb_build_array($2::text)) IS TRUE FROM nodes n JOIN node_qualifications q ON q.id=n.qualification_id JOIN node_artifact_policies p ON p.id=$3 WHERE n.id=$1 AND n.reported_generation=q.generation_sha256 AND p.revoked_at IS NULL AND p.pool=n.pool AND q.receipt->'host_generation'->'artifacts'=p.manifest`, node, spec.EffectiveRuntimeProfile().SHA256(), spec.ArtifactPolicyID).Scan(&raw, &capable)
	if errors.Is(e, sql.ErrNoRows) {
		return ErrNoCapacity
	}
	if e != nil {
		return e
	}
	var g hostruntime.HostGeneration
	if json.Unmarshal(raw, &g) != nil {
		return ErrNoCapacity
	}
	if !g.ValidRuntimeProfile() {
		return ErrNoCapacity
	}
	// An explicitly bound base cannot reinterpret omitted legacy command identity.
	// The fleet enforces this same distinction before creating a runtime route.
	if g.RuntimeProfile != nil && spec.RuntimeProfile == nil {
		return ErrNoCapacity
	}
	if g.EffectiveRuntimeProfile() != spec.EffectiveRuntimeProfile() {
		return ErrNoCapacity
	}
	if spec.RuntimeProfile != nil && !capable {
		return ErrNoCapacity
	}
	return nil
}
