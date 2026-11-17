package enrollment

import (
	"context"
	"crypto/x509"
	"database/sql"
)

// LockIdentity authenticates a transport-verified certificate against current
// database identity under the node lock. Callers must obey quota/policy/node lock order.
func LockIdentity(ctx context.Context, tx *sql.Tx, leaf *x509.Certificate) (string, error) {
	id, _, _, _, e := lockIdentity(ctx, tx, leaf)
	return id, e
}

// RefusedFingerprintLimit bounds one RefusedCertificateFingerprints snapshot.
// Certificates live at most 24 h, so the set holds only recent rotations and
// revocations; a larger set is reported as incomplete, never truncated silently.
const RefusedFingerprintLimit = 65536

// RefusedCertificateFingerprints returns the SHA-256 DER fingerprints of
// unexpired node certificates that can never authenticate again: the node is
// revoked, the certificate is retired, or its rotation overlap has ended. Each
// of these states is terminal (revoked_at is never cleared, retired is never
// reactivated, overlap_until is never extended), so callers may refuse these
// fingerprints before any per-request identity check. Reversible refusals
// (node state other than Validating, not_before in the future) are excluded:
// the authoritative LockIdentity check still runs for every admitted request.
func RefusedCertificateFingerprints(ctx context.Context, db *sql.DB) ([][32]byte, bool, error) {
	rows, e := db.QueryContext(ctx, `SELECT c.fingerprint FROM node_certificates c JOIN nodes n ON n.id=c.node_id WHERE c.not_after>clock_timestamp() AND (n.revoked_at IS NOT NULL OR c.status='retired' OR (c.status='overlap' AND c.overlap_until<=clock_timestamp())) ORDER BY c.not_after DESC LIMIT $1`, RefusedFingerprintLimit+1)
	if e != nil {
		return nil, false, e
	}
	defer rows.Close()
	var out [][32]byte
	for rows.Next() {
		var raw []byte
		if e = rows.Scan(&raw); e != nil {
			return nil, false, e
		}
		if len(raw) != 32 {
			continue
		}
		out = append(out, [32]byte(raw))
	}
	if e = rows.Err(); e != nil {
		return nil, false, e
	}
	if len(out) > RefusedFingerprintLimit {
		return out[:RefusedFingerprintLimit], false, nil
	}
	return out, true, nil
}
