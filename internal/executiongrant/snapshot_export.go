package executiongrant

import (
	"crypto/ed25519"
	"encoding/base64"
	"time"
)

const SnapshotExportBeginScope = "linux_snapshot_export_begin"
const SnapshotExportReadScope = "linux_snapshot_export_read"
const SnapshotExportReleaseScope = "linux_snapshot_export_release"

func snapshotExportScope(scope string) bool {
	return scope == SnapshotExportBeginScope || scope == SnapshotExportReadScope || scope == SnapshotExportReleaseScope
}

// SignSnapshotExport binds a fresh begin/read attempt to its entire command.
// Release instead binds the hash of the terminal decision, whose body includes
// the original command hash. A read capability never authorizes reference release.
func (s *Signer) SignSnapshotExport(scope, hash, node, generation, operation string, now time.Time) (Grant, error) {
	if !snapshotExportScope(scope) {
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
func VerifySnapshotExportFor(public string, g Grant, scope, hash, node, generation, operation string, now time.Time) error {
	if !snapshotExportScope(scope) {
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
