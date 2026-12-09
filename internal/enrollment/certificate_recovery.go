package enrollment

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
)

type RecoveryTicket struct {
	ID        string    `json:"id"`
	NodeID    string    `json:"node_id"`
	ExpiresAt time.Time `json:"expires_at"`
	Token     string    `json:"-"`
}

func recoveryDigest(s string) ([]byte, error) {
	b, e := hex.DecodeString(s)
	if e != nil || len(b) != 32 || hex.EncodeToString(b) != s {
		return nil, ErrInvalid
	}
	return b, nil
}
func recoveryToken(raw string) ([]byte, error) {
	b, e := base64.RawURLEncoding.DecodeString(raw)
	if e != nil || len(b) != 32 || base64.RawURLEncoding.EncodeToString(b) != raw {
		return nil, ErrUnauthorized
	}
	h := sha256.Sum256(append([]byte("agents-cloud/node-certificate-recovery/v1\x00"), b...))
	return h[:], nil
}

// recoveryNode is always locked before ticket rows, matching rotation/revocation.
func recoveryNode(ctx context.Context, tx *sql.Tx, node string) (string, []byte, error) {
	var pool string
	var fp []byte
	var revoked bool
	e := tx.QueryRowContext(ctx, `SELECT pool,cert_fingerprint,revoked_at IS NOT NULL FROM nodes WHERE id=$1 FOR UPDATE`, node).Scan(&pool, &fp, &revoked)
	if errors.Is(e, sql.ErrNoRows) || revoked {
		return "", nil, ErrUnauthorized
	}
	return pool, fp, e
}
func recoveryExpired(ctx context.Context, tx *sql.Tx, node string, fp []byte) error {
	var ok bool
	e := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM nodes n JOIN node_certificates c ON c.node_id=n.id AND c.fingerprint=n.cert_fingerprint WHERE n.id=$1 AND n.cert_fingerprint=$2 AND n.cert_not_after<=clock_timestamp() AND c.status='active') AND NOT EXISTS(SELECT 1 FROM node_certificates WHERE node_id=$1 AND not_after>clock_timestamp() AND (status='active' OR (status='overlap' AND overlap_until>clock_timestamp())))`, node, fp).Scan(&ok)
	if e != nil {
		return e
	}
	if !ok {
		return ErrConflict
	}
	return nil
}

// IssueCertificateRecovery authorizes only an expired, still-active identity.
// Issuance replay returns metadata, never the raw one-use secret.
func (s *Store) IssueCertificateRecovery(ctx context.Context, actor, node, key, prior, csr string, ttl time.Duration) (RecoveryTicket, error) {
	var out RecoveryTicket
	p, e := recoveryDigest(prior)
	if e != nil {
		return out, e
	}
	c, e := recoveryDigest(csr)
	if e != nil {
		return out, e
	}
	if !text(key, 256) || ttl < time.Minute || ttl > 10*time.Minute || ttl%time.Second != 0 {
		return out, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return out, e
	}
	defer tx.Rollback()
	if e = admin(ctx, tx, actor); e != nil {
		return out, e
	}
	if _, e = tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1,0))", "node-recovery\x1f"+actor+"\x1f"+key); e != nil {
		return out, e
	}
	_, fp, e := recoveryNode(ctx, tx, node)
	if e != nil {
		return out, e
	}
	var op, oc []byte
	var seconds int64
	e = tx.QueryRowContext(ctx, `SELECT id,node_id,expires_at,prior_fingerprint,csr_sha256,ttl_seconds FROM node_certificate_recoveries WHERE issuer_user_id=$1 AND request_key=$2`, actor, key).Scan(&out.ID, &out.NodeID, &out.ExpiresAt, &op, &oc, &seconds)
	if e == nil {
		if out.NodeID != node || !bytes.Equal(op, p) || !bytes.Equal(oc, c) || seconds != int64(ttl/time.Second) {
			return RecoveryTicket{}, ErrConflict
		}
		return out, tx.Commit()
	}
	if !errors.Is(e, sql.ErrNoRows) {
		return out, e
	}
	if !bytes.Equal(fp, p) {
		return out, ErrConflict
	}
	if e = recoveryExpired(ctx, tx, node, p); e != nil {
		return out, e
	}
	raw := make([]byte, 32)
	if _, e = rand.Read(raw); e != nil {
		return out, e
	}
	out.Token = base64.RawURLEncoding.EncodeToString(raw)
	hash, _ := recoveryToken(out.Token)
	out.ID, e = randomID()
	if e != nil {
		return out, e
	}
	out.NodeID = node
	e = tx.QueryRowContext(ctx, `INSERT INTO node_certificate_recoveries(id,node_id,issuer_user_id,request_key,prior_fingerprint,csr_sha256,token_hash,ttl_seconds,expires_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8::bigint,clock_timestamp()+($8::bigint*interval '1 second')) RETURNING expires_at`, out.ID, node, actor, key, p, c, hash, int64(ttl/time.Second)).Scan(&out.ExpiresAt)
	if e != nil {
		return RecoveryTicket{}, e
	}
	// SEC-07: the issuing administrator is recorded with the ticket; an
	// issuance replay returned above and records nothing. Never the token or
	// its hash.
	if e = audit.RecordAndCommit(ctx, tx, audit.Admin(actor, "certificate.recovery.issue", audit.OutcomeSucceeded).Target("", node).With(
		"recovery_id", out.ID, "prior_fingerprint", prior, "csr_sha256", csr, "ttl_seconds", int64(ttl/time.Second))); e != nil {
		return RecoveryTicket{}, e
	}
	return out, nil
}

// RedeemCertificateRecovery is authorized by a one-use administrator ticket,
// not by an expired TLS identity. Exact consumed replay remains available only
// while the replacement is current and usable and its issuing admin is eligible.
func (s *Store) RedeemCertificateRecovery(ctx context.Context, token string, request []byte) (Identity, error) {
	var out Identity
	hash, e := recoveryToken(token)
	if e != nil {
		return out, e
	}
	csr, e := parseCSR(request)
	if e != nil {
		return out, e
	}
	ch := sha256.Sum256(csr.Raw)
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return out, e
	}
	defer tx.Rollback()
	var node, actor string
	e = tx.QueryRowContext(ctx, `SELECT node_id,issuer_user_id FROM node_certificate_recoveries WHERE token_hash=$1`, hash).Scan(&node, &actor)
	if errors.Is(e, sql.ErrNoRows) {
		return out, ErrUnauthorized
	}
	if e != nil {
		return out, e
	}
	if e = admin(ctx, tx, actor); e != nil {
		return out, e
	}
	pool, fp, e := recoveryNode(ctx, tx, node)
	if e != nil {
		return out, e
	}
	var prior, want, cert, ca, newfp []byte
	var consumed, expired, cancelled bool
	e = tx.QueryRowContext(ctx, `SELECT prior_fingerprint,csr_sha256,consumed_at IS NOT NULL,expires_at<=clock_timestamp(),cancelled_at IS NOT NULL,certificate_pem,ca_pem,new_fingerprint FROM node_certificate_recoveries WHERE token_hash=$1 FOR UPDATE`, hash).Scan(&prior, &want, &consumed, &expired, &cancelled, &cert, &ca, &newfp)
	if e != nil {
		return out, e
	}
	if !bytes.Equal(want, ch[:]) {
		return out, ErrConflict
	}
	if consumed {
		if !bytes.Equal(fp, newfp) {
			return out, ErrUnauthorized
		}
		var until time.Time
		e = tx.QueryRowContext(ctx, `SELECT not_after FROM node_certificates WHERE node_id=$1 AND fingerprint=$2 AND status='active' AND not_before<=clock_timestamp() AND not_after>clock_timestamp()`, node, newfp).Scan(&until)
		if errors.Is(e, sql.ErrNoRows) {
			return out, ErrUnauthorized
		}
		if e != nil {
			return out, e
		}
		return Identity{node, pool, cert, ca, until}, tx.Commit()
	}
	// A cancelled ticket (CancelCertificateRecovery) is refused exactly like
	// an expired one; the database keeps it from ever being consumed.
	if expired || cancelled {
		return out, ErrUnauthorized
	}
	if !bytes.Equal(fp, prior) {
		return out, ErrConflict
	}
	if e = recoveryExpired(ctx, tx, node, prior); e != nil {
		return out, e
	}
	var oldPEM []byte
	e = tx.QueryRowContext(ctx, `SELECT certificate_pem FROM node_certificates WHERE node_id=$1 AND fingerprint=$2`, node, prior).Scan(&oldPEM)
	if e != nil {
		return out, e
	}
	ob, _ := pem.Decode(oldPEM)
	if ob == nil {
		return out, ErrInvalid
	}
	old, e := x509.ParseCertificate(ob.Bytes)
	if e != nil {
		return out, e
	}
	oldKey, _ := x509.MarshalPKIXPublicKey(old.PublicKey)
	newKey, _ := x509.MarshalPKIXPublicKey(csr.PublicKey)
	if bytes.Equal(oldKey, newKey) {
		return out, ErrInvalid
	}
	if s.issuer == nil {
		return out, ErrUnavailable
	}
	cert, ca, e = s.issuer.Issue(csr, node, pool)
	if e != nil {
		return out, ErrUnavailable
	}
	leaf, e := validateIssued(csr, node, cert, ca)
	if e != nil {
		return out, e
	}
	issuer, e := s.issuedBy(leaf, ca)
	if e != nil {
		return out, e
	}
	nf := sha256.Sum256(leaf.Raw)
	if _, e = tx.ExecContext(ctx, `UPDATE node_certificates SET status='retired',overlap_until=NULL WHERE node_id=$1 AND status IN ('active','overlap')`, node); e != nil {
		return out, e
	}
	if _, e = tx.ExecContext(ctx, `INSERT INTO node_certificates(fingerprint,node_id,serial,certificate_pem,not_before,not_after,status,issuer_sha256) VALUES($1,$2,$3,$4,$5,$6,'active',$7)`, nf[:], node, leaf.SerialNumber.String(), cert, leaf.NotBefore, leaf.NotAfter, issuer); e != nil {
		return out, e
	}
	if _, e = tx.ExecContext(ctx, `UPDATE node_rotation_receipts SET superseded_at=clock_timestamp() WHERE node_id=$1 AND acknowledged_at IS NULL AND superseded_at IS NULL`, node); e != nil {
		return out, e
	}
	if _, e = tx.ExecContext(ctx, `UPDATE nodes SET cert_fingerprint=$2,cert_serial=$3,cert_not_before=$4,cert_not_after=$5,qualification_id=NULL,qualification_valid_until=NULL,qualification_epoch=qualification_epoch+1 WHERE id=$1`, node, nf[:], leaf.SerialNumber.String(), leaf.NotBefore, leaf.NotAfter); e != nil {
		return out, e
	}
	var consumedID string
	e = tx.QueryRowContext(ctx, `UPDATE node_certificate_recoveries SET consumed_at=clock_timestamp(),certificate_pem=$2,ca_pem=$3,new_fingerprint=$4 WHERE token_hash=$1 AND consumed_at IS NULL AND cancelled_at IS NULL AND expires_at>clock_timestamp() RETURNING id`, hash, cert, ca, nf[:]).Scan(&consumedID)
	if errors.Is(e, sql.ErrNoRows) {
		return out, ErrUnauthorized
	}
	if e != nil {
		return out, e
	}
	// SEC-07: the consuming redeem is recorded with the replacement; the
	// consumed replay returned above and records nothing.
	if e = audit.RecordAndCommit(ctx, tx, audit.Node(node, nf[:], "certificate.recovery.redeem", audit.OutcomeSucceeded).Authn(audit.AuthnTicket, "").Target("", node).With(
		"recovery_id", consumedID, "prior_fingerprint", hex.EncodeToString(prior), "fingerprint", hex.EncodeToString(nf[:]), "csr_sha256", hex.EncodeToString(ch[:]), "issuer_sha256", hex.EncodeToString(issuer))); e != nil {
		return out, e
	}
	return Identity{node, pool, cert, ca, leaf.NotAfter}, nil
}
