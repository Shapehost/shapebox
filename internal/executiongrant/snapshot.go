package executiongrant

import (
	"crypto/ed25519"
	"encoding/base64"
	"time"
)

const SnapshotCreateScope = "linux_snapshot_create"
const SnapshotDeleteScope = "linux_snapshot_delete"

// Snapshot commands bind their entire source or manifest identity in hash.
// Operation identifies the snapshot mutation, never a machine start authority.
func (s *Signer) SignSnapshot(scope, hash, node, generation, operation string, now time.Time) (Grant, error) {
	if scope != SnapshotCreateScope && scope != SnapshotDeleteScope {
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

func VerifySnapshotFor(public string, g Grant, scope, hash, node, generation, operation string, now time.Time) error {
	if scope != SnapshotCreateScope && scope != SnapshotDeleteScope {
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
