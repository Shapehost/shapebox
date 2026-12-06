package enrollment

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"time"

	"github.com/ccycv/agents-cloud/internal/audit"
)

// lockIdentity resolves the immutable fingerprint then locks its node before any
// certificate checks. Every writer locks the node first; clock checks follow it.
func lockIdentity(ctx context.Context, tx *sql.Tx, presented *x509.Certificate) (id, pool, status string, fingerprint []byte, err error) {
	if presented == nil || len(presented.Raw) == 0 {
		err = ErrUnauthorized
		return
	}
	parsed, e := x509.ParseCertificate(presented.Raw)
	if e != nil {
		err = ErrUnauthorized
		return
	}
	sum := sha256.Sum256(parsed.Raw)
	fingerprint = sum[:]
	e = tx.QueryRowContext(ctx, "SELECT node_id FROM node_certificates WHERE fingerprint=$1 AND serial=$2", fingerprint, parsed.SerialNumber.String()).Scan(&id)
	if errors.Is(e, sql.ErrNoRows) {
		err = ErrUnauthorized
		return
	}
	if e != nil {
		err = e
		return
	}
	var locked string
	e = tx.QueryRowContext(ctx, "SELECT id FROM nodes WHERE id=$1 FOR UPDATE", id).Scan(&locked)
	if errors.Is(e, sql.ErrNoRows) {
		err = ErrUnauthorized
		return
	}
	if e != nil {
		err = e
		return
	}
	e = tx.QueryRowContext(ctx, `SELECT n.pool,c.status FROM nodes n JOIN node_certificates c ON c.node_id=n.id WHERE n.id=$1 AND c.fingerprint=$2 AND n.state='Validating' AND n.revoked_at IS NULL AND c.not_before<=clock_timestamp() AND c.not_after>clock_timestamp() AND (c.status='active' OR (c.status='overlap' AND c.overlap_until>clock_timestamp()))`, id, fingerprint).Scan(&pool, &status)
	if errors.Is(e, sql.ErrNoRows) {
		// The certificate is this node's (fingerprint and serial matched
		// above, after transport chain verification). Only then is a
		// revocation named, so it reaches nobody but the revoked node.
		var revoked bool
		if e = tx.QueryRowContext(ctx, `SELECT revoked_at IS NOT NULL FROM nodes WHERE id=$1`, id).Scan(&revoked); e != nil {
			err = e
			return
		}
		if revoked {
			err = &RevokedError{NodeID: id}
			return
		}
		err = ErrUnauthorized
		return
	}
	err = e
	return
}

// RevokedError is a refusal of a certificate that belongs to a revoked node.
// It is an ErrUnauthorized, so every existing refusal path is unchanged; the
// node API alone answers it with the typed node_revoked body (nodeError).
type RevokedError struct{ NodeID string }

func (e *RevokedError) Error() string { return "node revoked" }

// Is keeps errors.Is(err, ErrUnauthorized) true for revoked certificates.
func (e *RevokedError) Is(target error) bool { return target == ErrUnauthorized }
func validateIssued(csr *x509.CertificateRequest, nodeID string, certPEM, caPEM []byte) (*x509.Certificate, error) {
	if len(certPEM) > 16384 || len(caPEM) > 16384 {
		return nil, ErrInvalid
	}
	block, rest := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, ErrInvalid
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, ErrInvalid
	}
	requested, e := x509.MarshalPKIXPublicKey(csr.PublicKey)
	if e != nil {
		return nil, ErrInvalid
	}
	issued, e := x509.MarshalPKIXPublicKey(leaf.PublicKey)
	if e != nil {
		return nil, ErrInvalid
	}
	if !bytes.Equal(requested, issued) || leaf.IsCA || leaf.NotAfter.Sub(leaf.NotBefore) > 24*time.Hour || leaf.SerialNumber == nil {
		return nil, ErrInvalid
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		return nil, ErrInvalid
	}
	if _, err = leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return nil, ErrInvalid
	}
	if len(leaf.URIs) != 1 || leaf.URIs[0].String() != "spiffe://agents-cloud/nodes/"+nodeID {
		return nil, ErrInvalid
	}
	return leaf, nil
}

// Rotate returns an immutable certificate receipt for identical CSR replay.
// The old identity remains usable for at most five minutes (and never beyond
// its certificate expiry); a second rotation requires acknowledgement first.
func (s *Store) Rotate(ctx context.Context, presented *x509.Certificate, key string, csrPEM []byte) (Identity, error) {
	if !text(key, 256) || len(csrPEM) > 16384 {
		return Identity{}, ErrInvalid
	}
	block, rest := pem.Decode(csrPEM)
	if block == nil || block.Type != "CERTIFICATE REQUEST" || len(bytes.TrimSpace(rest)) != 0 {
		return Identity{}, ErrInvalid
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil || csr.CheckSignature() != nil {
		return Identity{}, ErrInvalid
	}
	csrHash := sha256.Sum256(csr.Raw)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Identity{}, err
	}
	defer tx.Rollback()
	id, pool, status, fingerprint, err := lockIdentity(ctx, tx, presented)
	if err != nil {
		return Identity{}, err
	}
	var oldFingerprint, newFingerprint, priorCSR, certPEM, caPEM []byte
	err = tx.QueryRowContext(ctx, "SELECT old_fingerprint,new_fingerprint,csr_sha256,certificate_pem,ca_pem FROM node_rotation_receipts WHERE node_id=$1 AND rotation_key=$2", id, key).Scan(&oldFingerprint, &newFingerprint, &priorCSR, &certPEM, &caPEM)
	if err == nil {
		if !bytes.Equal(priorCSR, csrHash[:]) {
			return Identity{}, ErrConflict
		}
		if !bytes.Equal(fingerprint, oldFingerprint) && !bytes.Equal(fingerprint, newFingerprint) {
			return Identity{}, ErrUnauthorized
		}
		var expiry time.Time
		err = tx.QueryRowContext(ctx, "SELECT not_after FROM node_certificates WHERE node_id=$1 AND fingerprint=$2 AND status='active' AND not_before<=clock_timestamp() AND not_after>clock_timestamp()", id, newFingerprint).Scan(&expiry)
		if errors.Is(err, sql.ErrNoRows) {
			return Identity{}, ErrUnavailable
		}
		if err != nil {
			return Identity{}, err
		}
		return Identity{id, pool, certPEM, caPEM, expiry}, tx.Commit()
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return Identity{}, err
	}
	if status != "active" || s.issuer == nil {
		return Identity{}, ErrUnavailable
	}
	var pending bool
	if err = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM node_rotation_receipts WHERE node_id=$1 AND acknowledged_at IS NULL AND superseded_at IS NULL)", id).Scan(&pending); err != nil {
		return Identity{}, err
	}
	if pending {
		return Identity{}, ErrConflict
	}
	parsed, err := x509.ParseCertificate(presented.Raw)
	if err != nil {
		return Identity{}, ErrUnauthorized
	}
	oldKey, _ := x509.MarshalPKIXPublicKey(parsed.PublicKey)
	newKey, _ := x509.MarshalPKIXPublicKey(csr.PublicKey)
	if bytes.Equal(oldKey, newKey) {
		return Identity{}, ErrInvalid
	}
	certPEM, caPEM, err = s.issuer.Issue(csr, id, pool)
	if err != nil {
		return Identity{}, ErrInvalid
	}
	leaf, err := validateIssued(csr, id, certPEM, caPEM)
	if err != nil {
		return Identity{}, err
	}
	issuer, err := s.issuedBy(leaf, caPEM)
	if err != nil {
		return Identity{}, err
	}
	sum := sha256.Sum256(leaf.Raw)
	// Fresh expiry predicate also covers time spent inside the signer.
	var previous []byte
	err = tx.QueryRowContext(ctx, `UPDATE node_certificates SET status='overlap',overlap_until=LEAST(not_after,clock_timestamp()+interval '5 minutes') WHERE fingerprint=$1 AND status='active' AND not_after>clock_timestamp() RETURNING fingerprint`, fingerprint).Scan(&previous)
	if errors.Is(err, sql.ErrNoRows) {
		return Identity{}, ErrUnauthorized
	}
	if err != nil {
		return Identity{}, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO node_certificates(fingerprint,node_id,serial,certificate_pem,not_before,not_after,status,issuer_sha256) VALUES($1,$2,$3,$4,$5,$6,'active',$7)`, sum[:], id, leaf.SerialNumber.String(), certPEM, leaf.NotBefore, leaf.NotAfter, issuer)
	if err != nil {
		return Identity{}, err
	}
	_, err = tx.ExecContext(ctx, `UPDATE nodes SET cert_fingerprint=$2,cert_serial=$3,cert_not_before=$4,cert_not_after=$5 WHERE id=$1`, id, sum[:], leaf.SerialNumber.String(), leaf.NotBefore, leaf.NotAfter)
	if err != nil {
		return Identity{}, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO node_rotation_receipts(node_id,rotation_key,old_fingerprint,new_fingerprint,csr_sha256,certificate_pem,ca_pem) VALUES($1,$2,$3,$4,$5,$6,$7)`, id, key, fingerprint, sum[:], csrHash[:], certPEM, caPEM)
	if err != nil {
		return Identity{}, err
	}
	// SEC-07: the first issuance of a rotation is recorded with the receipt;
	// an exact replay returned above and records nothing. The rotation key is
	// node-chosen text and is not recorded.
	if err = audit.RecordAndCommit(ctx, tx, audit.Node(id, fingerprint, "certificate.rotate", audit.OutcomeSucceeded).Target("", id).With(
		"fingerprint", hex.EncodeToString(sum[:]), "csr_sha256", hex.EncodeToString(csrHash[:]), "issuer_sha256", hex.EncodeToString(issuer))); err != nil {
		return Identity{}, err
	}
	return Identity{id, pool, certPEM, caPEM, leaf.NotAfter}, nil
}

// AcknowledgeRotation requires the exact receipt's new active certificate.
func (s *Store) AcknowledgeRotation(ctx context.Context, presented *x509.Certificate, key string) error {
	if !text(key, 256) {
		return ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	id, _, status, fingerprint, err := lockIdentity(ctx, tx, presented)
	if err != nil {
		return err
	}
	if status != "active" {
		return ErrUnauthorized
	}
	var oldFingerprint, newFingerprint []byte
	var acknowledged bool
	err = tx.QueryRowContext(ctx, "SELECT old_fingerprint,new_fingerprint,acknowledged_at IS NOT NULL FROM node_rotation_receipts WHERE node_id=$1 AND rotation_key=$2", id, key).Scan(&oldFingerprint, &newFingerprint, &acknowledged)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrUnavailable
	}
	if err != nil {
		return err
	}
	if !bytes.Equal(newFingerprint, fingerprint) {
		return ErrUnauthorized
	}
	if acknowledged {
		return tx.Commit()
	}
	if _, err = tx.ExecContext(ctx, "UPDATE node_certificates SET status='retired',overlap_until=NULL WHERE node_id=$1 AND fingerprint=$2", id, oldFingerprint); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "UPDATE node_rotation_receipts SET acknowledged_at=clock_timestamp() WHERE node_id=$1 AND rotation_key=$2", id, key); err != nil {
		return err
	}
	return tx.Commit()
}
