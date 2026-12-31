package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"time"

	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// UpgradeSettlementReader is scoped to one independently pinned installation.
// Its zero value cannot confirm an outcome. No signing key is needed.
type UpgradeSettlementReader struct {
	db                       *sql.DB
	node, install, publicKey string
}

// NewUpgradeSettlementReader requires independent installation and
// execution trust. Neither pin can come from the enrolled node's report.
func (s *Store) NewUpgradeSettlementReader(node, install, publicKey string) (*UpgradeSettlementReader, error) {
	if s == nil || s.db == nil || !commandID.MatchString(node) || !commandHash.MatchString(install) ||
		len(publicKey) != base64.RawURLEncoding.EncodedLen(ed25519.PublicKeySize) || executiongrant.KeyIDFor(publicKey) == "" {
		return nil, ErrInvalid
	}
	return &UpgradeSettlementReader{s.db, node, install, publicKey}, nil
}

// Confirm requires the verified mTLS leaf, accepted node and original
// heartbeat from the same request. Recheck them against the locked node.
// A nil reviewer can only read an already reported, matching receipt.
func (r *UpgradeSettlementReader) Confirm(ctx context.Context, leaf *x509.Certificate, n enrollment.Node, seq int64, raw []byte) (upgradegrant.SettlementAck, error) {
	if ctx == nil || r == nil || r.db == nil || leaf == nil || len(leaf.Raw) == 0 || len(leaf.Raw) > 16<<10 ||
		n.ID != r.node || seq <= 0 || len(raw) > 16<<10 {
		return upgradegrant.SettlementAck{}, ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	peer := &x509.Certificate{Raw: bytes.Clone(leaf.Raw)}
	return compareAcceptedUpgradeReport(ctx, r.db, peer, n, seq, bytes.Clone(raw), r.install, r.publicKey, nil)
}
