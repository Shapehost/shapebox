package executiongrant

import (
	"crypto/ed25519"
	"encoding/base64"
	"time"
)

// SignPTYUntil binds the normal PTY grant to an additional authorization expiry.
// It never extends the ordinary grant lifetime or changes its wire format.
func (s *Signer) SignPTYUntil(hash, node, generation, operation, session string, now, until time.Time) (Grant, error) {
	g, e := s.SignPTY(hash, node, generation, operation, session, now)
	if e != nil {
		return Grant{}, e
	}
	return s.capPTYGrant(g, until)
}

// SignPTYDiscoveryUntil applies the same expiry cap to runtime discovery.
func (s *Signer) SignPTYDiscoveryUntil(hash, node, generation, operation string, now, until time.Time) (Grant, error) {
	g, e := s.SignPTYDiscovery(hash, node, generation, operation, now)
	if e != nil {
		return Grant{}, e
	}
	return s.capPTYGrant(g, until)
}
func (s *Signer) capPTYGrant(g Grant, until time.Time) (Grant, error) {
	until = until.UTC()
	if !until.After(g.Payload.IssuedAt) {
		return Grant{}, ErrInvalid
	}
	if until.Before(g.Payload.ExpiresAt) {
		g.Payload.ExpiresAt = until
	}
	if !validPayload(g.Payload) {
		return Grant{}, ErrInvalid
	}
	g.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(s.key, signingBytes(g.Payload)))
	return g, nil
}
