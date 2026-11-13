package executiongrant

import (
	"crypto/ed25519"
	"encoding/base64"
	"time"
)

const PublicationRestoreAbortScope = "linux_publication_restore_abort"

// The hash binds the immutable abort decision, including original spec and the
// distinct abort operation. It never authorizes import, seal, or guest start.
func (s *Signer) SignPublicationRestoreAbort(hash, node, generation, operation string, now time.Time) (Grant, error) {
	g, e := s.Sign(hash, node, generation, operation, now)
	if e != nil {
		return g, e
	}
	g.Payload.Scope = PublicationRestoreAbortScope
	g.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(s.key, signingBytes(g.Payload)))
	return g, nil
}
func VerifyPublicationRestoreAbortFor(public string, g Grant, hash, node, generation, operation string, now time.Time) error {
	if e := Verify(public, g, now); e != nil {
		return e
	}
	p := g.Payload
	if p.Scope != PublicationRestoreAbortScope || p.CommandSHA256 != hash || p.NodeID != node || p.NodeGenerationSHA256 != generation || p.OperationID != operation {
		return ErrInvalid
	}
	return nil
}
