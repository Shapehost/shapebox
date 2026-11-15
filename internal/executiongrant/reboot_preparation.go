package executiongrant

import (
	"crypto/ed25519"
	"encoding/base64"
	"time"
)

const RebootPreparationScope = "linux_reboot_inventory_prepare"
const RebootPreparedRetirementScope = "linux_reboot_prepared_retirement"
const RebootPreparationMaxLifetime = 120 * time.Second

// This grant permits read-only inventory, never retirement journal publication.
func (s *Signer) SignRebootPreparation(hash, node, generation, operation string, now, until time.Time) (Grant, error) {
	if now.IsZero() || !until.After(now) || until.Sub(now) > RebootPreparationMaxLifetime {
		return Grant{}, ErrInvalid
	}
	g, err := s.Sign(hash, node, generation, operation, now)
	if err != nil {
		return Grant{}, err
	}
	g.Payload.Scope, g.Payload.ExpiresAt = RebootPreparationScope, until.UTC()
	if !validPayload(g.Payload) {
		return Grant{}, ErrInvalid
	}
	g.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(s.key, signingBytes(g.Payload)))
	return g, nil
}
func VerifyRebootPreparationFor(public string, g Grant, hash, node, generation, operation string, now time.Time) error {
	if Verify(public, g, now) != nil {
		return ErrInvalid
	}
	p := g.Payload
	if p.Scope != RebootPreparationScope || p.CommandSHA256 != hash || p.NodeID != node || p.NodeGenerationSHA256 != generation || p.OperationID != operation {
		return ErrInvalid
	}
	return nil
}
