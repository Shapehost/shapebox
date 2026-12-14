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

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/nodepki"
)

// TicketExpectation binds a privately retained issuance response and request.
// Use the original database expiry, including fractional seconds. CSRPEM, when
// available, must come from the intended node through an independent channel.
type TicketExpectation struct {
	TicketID, ReservedNodeID, Pool, RequestKey string
	TTL                                        time.Duration
	ExpiresAt                                  time.Time
	CSRPEM                                     []byte
}

type TicketDisposition string

const (
	InspectTicket        TicketDisposition = "inspect"
	WithdrawUnusedTicket TicketDisposition = "withdraw_unused"
)

// TicketReceipt is a local observation, never a credential or proof of host
// possession. A consumed ticket can belong to a revoked node or a retired
// certificate. Only CSRMatched ties redemption to the caller's signed CSR.
type TicketReceipt struct {
	TicketID, ReservedNodeID string
	ExpiresAt                time.Time
	Status                   string // pending, expired, cancelled or consumed
	CancelledAt, ConsumedAt  time.Time
	CancellationReason       string
	CertificateSHA256        string
	CSRMatched, NodeRevoked  bool
}

// ReconcileTicket checks an existing reservation as its issuing administrator.
// It never issues, redeems, replays a credential, or revokes a node. Withdrawal
// cancels even an expired unused ticket. If redemption won, inspect the original
// issuance evidence instead. Errors, including uncertain commits, yield no receipt.
func (s *Store) ReconcileTicket(ctx context.Context, actor string, want TicketExpectation, disposition TicketDisposition) (TicketReceipt, error) {
	var zero TicketReceipt
	if !text(actor, 128) || !ticketIDPattern.MatchString(want.TicketID) || !ticketIDPattern.MatchString(want.ReservedNodeID) ||
		!text(want.Pool, 128) || !text(want.RequestKey, 256) || want.ExpiresAt.IsZero() ||
		want.TTL < time.Minute || want.TTL > time.Hour || want.TTL%time.Second != 0 ||
		(disposition != InspectTicket && disposition != WithdrawUnusedTicket) {
		return zero, ErrInvalid
	}
	var csr *x509.CertificateRequest
	var err error
	if want.CSRPEM != nil {
		csr, err = nodepki.ParseCSR(want.CSRPEM)
		if err != nil {
			return zero, ErrInvalid
		}
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return zero, err
	}
	defer tx.Rollback()
	if err = admin(ctx, tx, actor); err != nil {
		return zero, err
	}
	var expires time.Time
	var consumed, cancelled sql.NullTime
	err = tx.QueryRowContext(ctx, `SELECT expires_at,consumed_at,cancelled_at
 FROM enrollment_tickets WHERE id=$1 AND issuer_user_id=$2 AND reserved_node_id=$3
 AND pool=$4 AND idempotency_key=$5 AND requested_ttl_seconds=$6 FOR UPDATE`,
		want.TicketID, actor, want.ReservedNodeID, want.Pool, want.RequestKey, int64(want.TTL/time.Second)).Scan(&expires, &consumed, &cancelled)
	if errors.Is(err, sql.ErrNoRows) || err == nil && !expires.Equal(want.ExpiresAt) {
		return zero, ErrUnavailable
	}
	if err != nil {
		return zero, err
	}
	out := TicketReceipt{TicketID: want.TicketID, ReservedNodeID: want.ReservedNodeID, ExpiresAt: expires}
	history := audit.EnrollmentHistory{TicketID: want.TicketID, NodeID: want.ReservedNodeID, Issuer: actor,
		TTLSeconds: int64(want.TTL / time.Second), IssuedAt: expires.Add(-want.TTL), ConsumedAt: consumed.Time, CancelledAt: cancelled.Time}
	var reason string
	var cancelledAt sql.NullTime
	err = tx.QueryRowContext(ctx, `SELECT reason,created_at,actor_user_id FROM enrollment_ticket_cancellations WHERE ticket_id=$1 FOR SHARE`, want.TicketID).Scan(&reason, &cancelledAt, &history.CancelledBy)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return zero, err
	}
	history.Reason = reason
	if cancelled.Valid != cancelledAt.Valid || cancelled.Valid && (cancelled.Time.IsZero() || !cancelled.Time.Equal(cancelledAt.Time) || !ValidCancellationReason(reason)) {
		return zero, ErrUnavailable
	}
	if consumed.Valid {
		if cancelled.Valid || !consumed.Time.Before(expires) || consumed.Time.Before(expires.Add(-want.TTL)) {
			return zero, ErrUnavailable
		}
		out.Status, out.ConsumedAt = "consumed", consumed.Time
		if err = s.verifyRedemption(ctx, tx, want.Pool, csr, &out, &history); err != nil {
			return zero, err
		}
	} else {
		// Check expiry after acquiring the lock. A reservation collision
		// cannot establish consumption or authorize an automatic retry.
		var expired, collision bool
		err = tx.QueryRowContext(ctx, `SELECT expires_at<=clock_timestamp(),EXISTS(SELECT 1 FROM nodes WHERE id=reserved_node_id)
 FROM enrollment_tickets WHERE id=$1`, want.TicketID).Scan(&expired, &collision)
		if err != nil {
			return zero, err
		}
		if collision {
			return zero, ErrConflict
		}
		switch {
		case cancelled.Valid:
			out.Status, out.CancelledAt, out.CancellationReason = "cancelled", cancelled.Time, reason
		case expired:
			out.Status = "expired"
		default:
			out.Status = "pending"
		}
	}
	ok, err := audit.MatchesEnrollment(ctx, tx, history)
	if err != nil {
		return zero, err
	}
	if !ok {
		return zero, ErrUnavailable
	}
	if !consumed.Valid && !cancelled.Valid && disposition == WithdrawUnusedTicket {
		c, err := commitTicketCancellation(ctx, tx, actor, CancelWithdrawn, TicketCancellation{TicketID: want.TicketID, ReservedNodeID: want.ReservedNodeID, Pool: want.Pool})
		if err != nil {
			return zero, err
		}
		out.Status, out.CancelledAt, out.CancellationReason = "cancelled", c.CancelledAt, c.Reason
		return out, nil
	}
	if err = tx.Commit(); err != nil {
		return zero, err
	}
	return out, nil
}

// Verify at the original consumption time. The active certificate projection
// in nodes may have changed through rotation or recovery.
func (s *Store) verifyRedemption(ctx context.Context, tx *sql.Tx, pool string, csr *x509.CertificateRequest, out *TicketReceipt, history *audit.EnrollmentHistory) error {
	var state string
	var created time.Time
	err := tx.QueryRowContext(ctx, `SELECT state,revoked_at IS NOT NULL,created_at
 FROM nodes WHERE id=$1 AND pool=$2 AND created_at BETWEEN $3 AND $4
 AND (revoked_at IS NULL OR revoked_at >= $4) FOR SHARE`, out.ReservedNodeID, pool, history.IssuedAt, out.ConsumedAt).Scan(&state, &out.NodeRevoked, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrUnavailable
	}
	if err != nil {
		return err
	}
	if state != "Validating" && state != "Revoked" || out.NodeRevoked != (state == "Revoked") {
		return ErrUnavailable
	}
	var certPEM, der, caPEM, csrHash, issuer []byte
	var serial string
	var before, after time.Time
	err = tx.QueryRowContext(ctx, `SELECT t.certificate_pem,t.certificate_der,t.ca_pem,t.csr_sha256,c.issuer_sha256,c.serial,c.not_before,c.not_after
 FROM enrollment_tickets t JOIN node_certificates c ON c.node_id=t.node_id
 AND c.fingerprint=sha256(t.certificate_der) AND c.certificate_pem=t.certificate_pem
 WHERE t.id=$1 AND t.node_id=$2 AND c.created_at BETWEEN $4 AND t.consumed_at AND octet_length(t.certificate_pem) BETWEEN 1 AND $3
 AND octet_length(t.ca_pem) BETWEEN 1 AND $3 AND octet_length(t.certificate_der) BETWEEN 1 AND $3 FOR SHARE OF c`,
		out.TicketID, out.ReservedNodeID, nodepki.MaxPEMBytes, created).Scan(&certPEM, &der, &caPEM, &csrHash, &issuer, &serial, &before, &after)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrUnavailable
	}
	if err != nil {
		return err
	}
	ca, err := nodepki.ParseCA(caPEM)
	if err != nil {
		return ErrUnavailable
	}
	caSum := sha256.Sum256(ca.Raw)
	// A read-only reconciler may load the active CA without a signer.
	trusted := bytes.Equal(s.active, issuer)
	if s.trust != nil {
		role := s.loadedRole(issuer)
		trusted = role == "verify_only" || role == "active" && (s.active == nil || trusted)
	}
	if !bytes.Equal(issuer, caSum[:]) || !trusted {
		return ErrUnavailable
	}
	// The issuer writes exactly one PEM block for this DER. pem.Decode
	// alone skips arbitrary preceding text and malformed blocks.
	if !bytes.Equal(certPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})) {
		return ErrUnavailable
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil || leaf.IsCA || leaf.SerialNumber == nil || leaf.SerialNumber.String() != serial ||
		!leaf.NotBefore.Equal(before) || !leaf.NotAfter.Equal(after) || after.Sub(before) > 24*time.Hour || !out.ConsumedAt.Before(after) ||
		len(leaf.URIs) != 1 || leaf.URIs[0].String() != "spiffe://shapebox/nodes/"+out.ReservedNodeID {
		return ErrUnavailable
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	if _, err = leaf.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: out.ConsumedAt, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return ErrUnavailable
	}
	if csr != nil {
		sum := sha256.Sum256(csr.Raw)
		if !bytes.Equal(sum[:], csrHash) || !bytes.Equal(csr.RawSubjectPublicKeyInfo, leaf.RawSubjectPublicKeyInfo) {
			return ErrConflict
		}
		out.CSRMatched = true
	}
	sum := sha256.Sum256(der)
	history.Fingerprint, history.CSRHash = sum[:], csrHash
	out.CertificateSHA256 = hex.EncodeToString(sum[:])
	return nil
}
