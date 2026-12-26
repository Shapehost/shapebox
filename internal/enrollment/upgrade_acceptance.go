package enrollment

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"time"

	"github.com/shapehost/shapebox/internal/nodepki"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Supplied independently of the heartbeat. The installer derives sequence
// from the stopped agent, including attempts which never reached this store.
// The service invocation stays on the installation.
type upgradeHeartbeatExpectation struct {
	node        string
	certificate [32]byte
	expires     time.Time
	sequence    int64
	generation  string
	pending     upgradegrant.Pending
}

// Only the authenticated live request can supply the peer and original
// capability bytes. Never replay a stored JSONB value through this path.
// No public handler selects an attempt based on a capability alone.
func (s *Store) acceptUpgradeHeartbeat(ctx context.Context, leaf *x509.Certificate, seq int64, capabilities json.RawMessage, want upgradeHeartbeatExpectation) (Node, error) {
	if ctx == nil || ctx.Err() != nil || leaf == nil || len(leaf.Raw) == 0 || len(leaf.Raw) > nodepki.MaxPEMBytes || len(capabilities) > 16<<10 ||
		!qualificationKeyPattern.MatchString(want.node) || seq <= 0 || seq != want.sequence || !generationPattern.MatchString(want.generation) || !want.pending.Valid() || want.certificate == [32]byte{} {
		return Node{}, ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	peer, err := x509.ParseCertificate(bytes.Clone(leaf.Raw))
	if err != nil || sha256.Sum256(peer.Raw) != want.certificate || !peer.NotAfter.Equal(want.expires) {
		return Node{}, ErrUnauthorized
	}
	raw := bytes.Clone(capabilities)
	// Reject duplicate members before the permissive ordinary heartbeat decoder
	// or PostgreSQL can collapse them. Other capabilities remain independent.
	if !want.pending.MatchesCapabilities(raw, want.generation) {
		return Node{}, ErrConflict
	}
	n, err := s.heartbeat(ctx, peer, seq, raw, &want)
	if err != nil {
		return Node{}, err
	}
	if ctx.Err() != nil {
		return Node{}, ctx.Err()
	}
	return n, nil
}

// Recheck the accepted inventory under lock after any generation change.
// The node's current certificate must be the one that authenticated this
// request. Overlap remains available to ordinary heartbeat clients.
func (w upgradeHeartbeatExpectation) check(ctx context.Context, tx *sql.Tx, n Node, raw json.RawMessage) error {
	if n.ID != w.node || n.Sequence != w.sequence || n.LastHeartbeat == nil || !n.ExpiresAt.Equal(w.expires) || (n.State != "Validating" && n.State != "Ready") {
		return ErrConflict
	}
	var ok bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS (
 SELECT 1 FROM nodes n JOIN node_certificates c ON c.node_id=n.id AND c.fingerprint=n.cert_fingerprint
 WHERE n.id=$1 AND n.cert_fingerprint=$2 AND n.revoked_at IS NULL AND n.state='Validating'
 AND c.status='active' AND c.not_after=$3 AND c.not_after>clock_timestamp()
 AND n.last_sequence=$4 AND n.last_heartbeat_at=$5 AND n.last_heartbeat_at<=clock_timestamp()
 AND n.last_heartbeat_at>=c.not_before AND n.reported_generation=$6
 AND n.capabilities=$7::jsonb AND n.capabilities=$8::jsonb)`,
		w.node, w.certificate[:], w.expires, w.sequence, *n.LastHeartbeat, w.generation, string(raw), string(n.Capabilities)).Scan(&ok)
	if err != nil {
		return err
	}
	if !ok {
		return ErrConflict
	}
	return nil
}
