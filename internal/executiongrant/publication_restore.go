package executiongrant

import (
	"crypto/ed25519"
	"encoding/base64"
	"time"
)

const PublicationRestoreBeginScope = "linux_publication_restore_begin"
const PublicationRestoreWriteScope = "linux_publication_restore_write"
const PublicationRestoreSealScope = "linux_publication_restore_seal"

func publicationRestoreScope(scope string) bool {
	return scope == PublicationRestoreBeginScope || scope == PublicationRestoreWriteScope || scope == PublicationRestoreSealScope
}

// SignPublicationRestore binds each import capability to the immutable machine command.
func (s *Signer) SignPublicationRestore(scope, hash, node, generation, operation string, now time.Time) (Grant, error) {
	if !publicationRestoreScope(scope) {
		return Grant{}, ErrInvalid
	}
	g, err := s.Sign(hash, node, generation, operation, now)
	if err != nil {
		return Grant{}, err
	}
	g.Payload.Scope = scope
	g.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(s.key, signingBytes(g.Payload)))
	return g, nil
}
func VerifyPublicationRestoreFor(public string, g Grant, scope, hash, node, generation, operation string, now time.Time) error {
	if !publicationRestoreScope(scope) {
		return ErrInvalid
	}
	if err := Verify(public, g, now); err != nil {
		return err
	}
	p := g.Payload
	if p.Scope != scope || p.CommandSHA256 != hash || p.NodeID != node || p.NodeGenerationSHA256 != generation || p.OperationID != operation {
		return ErrInvalid
	}
	return nil
}
