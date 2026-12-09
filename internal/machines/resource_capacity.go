package machines

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// Callers hold the node lock before reading capacity and accepted evidence.
// This is enrolled-node qualification evidence, not independent root attestation.
func resourceCapacityEvidence(ctx context.Context, tx *sql.Tx, node string, c Capacity) error {
	var raw []byte
	var generation string
	var current bool
	e := tx.QueryRowContext(ctx, `SELECT q.receipt->'host_generation',COALESCE(n.reported_generation,''),COALESCE(q.node_id=n.id AND q.epoch=n.qualification_epoch AND q.generation_sha256=n.reported_generation AND q.accepted_at IS NOT NULL AND q.retired_at IS NULL AND q.valid_until>clock_timestamp() AND n.qualification_valid_until>clock_timestamp() AND n.revoked_at IS NULL AND n.cert_not_after>clock_timestamp(),false) FROM nodes n LEFT JOIN node_qualifications q ON q.id=n.qualification_id WHERE n.id=$1`, node).Scan(&raw, &generation, &current)
	if errors.Is(e, sql.ErrNoRows) {
		return ErrNoCapacity
	}
	if e != nil {
		return e
	}
	return validateResourceCapacity(c, raw, generation, current)
}
func validateResourceCapacity(c Capacity, raw []byte, generation string, current bool) error {
	var fields map[string]json.RawMessage
	if len(raw) > 65536 || (len(raw) > 0 && json.Unmarshal(raw, &fields) != nil) {
		return ErrNoCapacity
	}
	envelope := fields["resource_envelope"]
	if len(envelope) == 0 || bytes.Equal(envelope, []byte("null")) {
		if c.ResourcePolicySHA256 != nil {
			return ErrNoCapacity
		}
		return nil
	}
	if !current {
		return ErrNoCapacity
	}
	var g hostruntime.HostGeneration
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&g) != nil || d.Decode(&struct{}{}) != io.EOF {
		return ErrNoCapacity
	}
	observation := hostruntime.GenerationObservation{Version: 1, Scope: "generation_observation", Generation: g, SHA256: generation}
	if !observation.Valid() || g.ResourceEnvelope == nil || !g.ResourceEnvelope.AllowsCapacity(c.VCPUs, c.MemoryMiB, c.DiskMiB) {
		return ErrNoCapacity
	}
	if c.ResourcePolicySHA256 != nil && g.ResourceEnvelope.PolicySHA256() != *c.ResourcePolicySHA256 {
		return ErrNoCapacity
	}
	return nil
}
func qualifiedResourceCapacity(ctx context.Context, tx *sql.Tx, node string) error {
	var c Capacity
	var pin sql.NullString
	e := tx.QueryRowContext(ctx, `SELECT vcpus,memory_mib,disk_mib,resource_policy_sha256 FROM node_capacities WHERE node_id=$1`, node).Scan(&c.VCPUs, &c.MemoryMiB, &c.DiskMiB, &pin)
	if errors.Is(e, sql.ErrNoRows) {
		return ErrNoCapacity
	}
	if e != nil {
		return e
	}
	if pin.Valid {
		c.ResourcePolicySHA256 = &pin.String
	}
	return resourceCapacityEvidence(ctx, tx, node, c)
}
