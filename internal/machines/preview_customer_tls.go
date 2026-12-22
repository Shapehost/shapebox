package machines

import (
	"context"
	"crypto/tls"

	"github.com/shapehost/shapebox/internal/previeworigin"
)

// TLSConfig checks the assignment before publication and again during
// each handshake. The setup context is never reused for a connection.
// Request authorization and draining existing connections are separate.
func (c *CustomerPreview) TLSConfig(ctx context.Context, policy previeworigin.Policy, material previeworigin.CustomerCertificates) (*tls.Config, error) {
	if ctx == nil || ctx.Err() != nil || !c.MatchesPolicy(policy) || c.store.db == nil {
		return nil, ErrConflict
	}
	store, authority, proof := c.store, c.authority, c.proof
	a, b := proof.assignment, proof.reservation
	if material.End.After(a.Expires) || b.Generation != a.Generation {
		return nil, ErrConflict
	}
	current := func(step context.Context, project, origin string, generation int64) bool {
		return project == a.Project && origin == a.Origin && generation == a.Generation &&
			store.customerProofCurrent(step, authority, a, b, proof.receipt, project, origin, generation)
	}
	cfg, err := policy.CustomerTLSConfig(ctx, a.Project, a.Generation, material, current)
	if err != nil || ctx.Err() != nil {
		return nil, ErrConflict
	}
	return cfg, nil
}
