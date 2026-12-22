package machines

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/teardownproof"
)

// Compare the locked client's observation within the caller's pinned SQL
// snapshot. ReconcileTicket independently verifies the original certificate
// and CSR. Here the same leaf and challenge must still be selected. Historical
// agreement neither renews a qualification nor authorizes a live connection.
func checkTeardownQualifiedClient(ctx context.Context, tx *sql.Tx, pin teardownEnrollmentPin, want teardownproof.QualifiedClient, enrollment [32]byte) error {
	if ctx == nil || tx == nil || enrollment == [32]byte{} || assignmentReviewExpired(ctx) || !want.Valid() ||
		pin.NodeID != want.NodeID || pin.Certificate != want.Certificate || pin.CSRSHA256 != hex.EncodeToString(want.CSR[:]) ||
		pin.ChallengeID != want.ChallengeID || pin.GenerationSHA256 != want.GenerationSHA256 || pin.ReceiptSHA256 != want.ReceiptSHA256 ||
		!commandHash.MatchString(pin.InstallPlanSHA256) || !commandID.MatchString(pin.TicketID) || !reviewIdentity.MatchString(pin.Issuer) ||
		pin.TTLSeconds < 60 || pin.TTLSeconds > 3600 {
		return ErrConflict
	}

	var raw, poolHash, requestHash []byte
	var ticketExpires, consumed time.Time
	var issued, expires, accepted, validUntil time.Time
	err := tx.QueryRowContext(ctx, `
 SELECT q.receipt,q.issued_at,q.expires_at,q.accepted_at,q.valid_until,
 pg_catalog.sha256(pg_catalog.convert_to(t.pool,'UTF8')),
 pg_catalog.sha256(pg_catalog.convert_to(t.idempotency_key,'UTF8')),t.expires_at,t.consumed_at
 FROM nodes n
 JOIN enrollment_tickets t ON t.node_id=n.id AND t.reserved_node_id=n.id AND t.pool=n.pool
 JOIN node_certificates c ON c.node_id=n.id AND c.fingerprint=n.cert_fingerprint
 JOIN node_qualifications q ON q.node_id=n.id AND q.id=n.qualification_id
 WHERE n.id=$1 AND n.state='Validating' AND n.revoked_at IS NULL
 AND n.last_sequence=$2 AND n.last_heartbeat_at IS NOT NULL AND n.cert_fingerprint=$3
 AND t.id=$4 AND t.issuer_user_id=$5 AND t.requested_ttl_seconds=$6 AND t.csr_sha256=$7
 AND t.consumed_at<t.expires_at AND t.cancelled_at IS NULL
 AND c.status='active' AND c.fingerprint=pg_catalog.sha256(t.certificate_der)
 AND c.certificate_pem=t.certificate_pem AND c.serial=n.cert_serial
 AND c.not_before=n.cert_not_before AND c.not_after=n.cert_not_after
 AND pg_catalog.sha256(pg_catalog.convert_to(q.request_key,'UTF8'))=$12
 AND q.id=$8 AND q.epoch=$9 AND q.epoch=n.qualification_epoch
 AND q.generation_sha256=$10 AND q.generation_sha256=n.reported_generation
 AND q.receipt_sha256=$11 AND q.retired_at IS NULL AND q.accepted_at IS NOT NULL
 AND q.valid_until=n.qualification_valid_until AND pg_catalog.octet_length(q.receipt::text)<=65536
 AND NOT EXISTS (SELECT FROM node_qualifications newer WHERE newer.node_id=n.id
     AND newer.id<>q.id AND newer.accepted_at>=q.accepted_at)
 AND NOT EXISTS (SELECT FROM node_qualification_anchors a WHERE a.node_id=n.id
     AND (a.challenge_id=q.id OR a.accepted_at>=q.accepted_at))`,
		want.NodeID, want.Sequence, want.Certificate[:], pin.TicketID, pin.Issuer, pin.TTLSeconds, want.CSR[:],
		want.ChallengeID, want.Epoch, want.GenerationSHA256, want.ReceiptSHA256, want.RequestKeySHA256[:]).
		Scan(&raw, &issued, &expires, &accepted, &validUntil, &poolHash, &requestHash, &ticketExpires, &consumed)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrConflict
	}
	if err != nil {
		return err
	}
	// The selected node is unrevoked in this snapshot. Compare the ticket
	// with the digest both administrators approved for this installation.
	if len(poolHash) != 32 || len(requestHash) != 32 {
		return ErrConflict
	}
	digest, err := pin.enrollmentDigestFromTicket([32]byte(poolHash), [32]byte(requestHash), ticketExpires, consumed, false)
	if err != nil || digest != enrollment {
		return ErrConflict
	}
	var receipt hostruntime.Receipt
	if issued.UnixMicro() != want.IssuedMicros || expires.UnixMicro() != want.ExpiresMicros ||
		accepted.UnixMicro() != want.AcceptedMicros || validUntil.UnixMicro() != want.ValidUntilMicros ||
		restartReceiptIntegrity(raw, want.ReceiptSHA256, want.GenerationSHA256, want.ChallengeID) != nil ||
		decodeStrictJSON(raw, &receipt) != nil || !receipt.ValidQualificationEvidence() ||
		receipt.StartedAt.Before(issued) || receipt.CompletedAt.After(expires) ||
		receipt.CompletedAt.After(accepted.Add(5*time.Second)) || receipt.CompletedAt.Sub(receipt.StartedAt) > 2*time.Minute ||
		assignmentReviewExpired(ctx) {
		return ErrConflict
	}
	return nil
}
