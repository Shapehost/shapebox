package machines

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

func (s TemplateSpec) EffectiveNetworkMode() string {
	if s.NetworkMode == "" {
		return "isolated_no_nic"
	}
	return s.NetworkMode
}
func validNetworkMode(mode string) bool { return mode == "" || mode == "restricted_ipv4_egress" }

// Read the current qualification while the caller holds the node identity lock.
// Artifact/readiness checks remain mandatory in each caller; this adds the
// complete network proof without translating its predicates into SQL.
func qualifiedNetwork(ctx context.Context, tx *sql.Tx, node, mode string) error {
	if !validNetworkMode(mode) {
		return ErrInvalid
	}
	if mode == "" {
		return nil
	}
	var raw, generation []byte
	e := tx.QueryRowContext(ctx, `SELECT q.receipt->'evidence'->'network', q.receipt->'host_generation' FROM nodes n JOIN node_qualifications q ON q.id=n.qualification_id WHERE n.id=$1`, node).Scan(&raw, &generation)
	if errors.Is(e, sql.ErrNoRows) {
		return ErrNoCapacity
	}
	if e != nil {
		return e
	}
	var proof hostruntime.NetworkEvidence
	var g hostruntime.HostGeneration
	if json.Unmarshal(generation, &g) != nil || !g.ValidRuntimeProfile() || json.Unmarshal(raw, &proof) != nil || !proof.PassedForProfile(g.EffectiveRuntimeProfile()) {
		return ErrNoCapacity
	}
	return nil
}
