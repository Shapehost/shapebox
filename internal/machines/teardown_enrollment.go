package machines

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/nodepki"
)

// Private input to the installation approval. Run outside the inventory
// transaction because ticket reconciliation takes its own locks. The source
// still has to verify the complete witnessed history and original DATA.
// Neither the request key nor the CSR travels with an approval.
func (p teardownEnrollmentPin) enrollmentDigest(ctx context.Context, nodes *enrollment.Store, want enrollment.TicketExpectation, scope teardownReviewScope, evidence *teardownInventoryEvidence) ([32]byte, error) {
	var zero [32]byte
	if ctx == nil || assignmentReviewExpired(ctx) || nodes == nil || evidence == nil ||
		!scope.valid() || scope.NodeID != p.NodeID || scope.InstallPlanSHA256 != p.InstallPlanSHA256 ||
		scope.GenerationSHA256 != p.GenerationSHA256 || scope.QualificationChallengeID != p.ChallengeID ||
		evidence.qualificationNode != p.NodeID || evidence.qualificationChallenge != p.ChallengeID ||
		!evidence.Generation.ValidQualificationGeneration() || evidence.Generation.SHA256() != p.GenerationSHA256 ||
		!commandHash.MatchString(p.ReceiptSHA256) || evidence.QualificationReceiptSHA256 != p.ReceiptSHA256 ||
		!reviewIdentity.MatchString(p.Issuer) || p.TicketID != want.TicketID || want.ReservedNodeID != p.NodeID ||
		p.TTLSeconds < 60 || p.TTLSeconds > 3600 || want.TTL != time.Duration(p.TTLSeconds)*time.Second ||
		p.Certificate == zero || len(want.CSRPEM) > nodepki.MaxPEMBytes {
		return zero, ErrConflict
	}

	want.CSRPEM = bytes.Clone(want.CSRPEM)
	csr, err := nodepki.ParseCSR(want.CSRPEM)
	if err != nil {
		return zero, ErrConflict
	}
	digest := sha256.Sum256(csr.Raw)
	if hex.EncodeToString(digest[:]) != p.CSRSHA256 {
		return zero, ErrConflict
	}
	receipt, err := nodes.ReconcileTicket(ctx, p.Issuer, want, enrollment.InspectTicket)
	if err != nil {
		return zero, err
	}
	if assignmentReviewExpired(ctx) || receipt.Status != "consumed" || !receipt.CSRMatched ||
		receipt.ReservedNodeID != p.NodeID || receipt.TicketID != p.TicketID || receipt.CertificateSHA256 != hex.EncodeToString(p.Certificate[:]) ||
		!receipt.CancelledAt.IsZero() || receipt.CancellationReason != "" || !receipt.ExpiresAt.Equal(want.ExpiresAt) {
		return zero, ErrConflict
	}
	return p.enrollmentDigestFromTicket(sha256.Sum256([]byte(want.Pool)), sha256.Sum256([]byte(want.RequestKey)),
		receipt.ExpiresAt, receipt.ConsumedAt, receipt.NodeRevoked)
}

// Use the same signed fields during reconciliation and the issuer's SQL
// comparison. Only hashes of the pool and request key leave that snapshot.
func (p teardownEnrollmentPin) enrollmentDigestFromTicket(poolHash, requestHash [32]byte, expires, consumed time.Time, revoked bool) ([32]byte, error) {
	if p.TTLSeconds < 60 || p.TTLSeconds > 3600 || expires.IsZero() || consumed.IsZero() ||
		consumed.Before(expires.Add(-time.Duration(p.TTLSeconds)*time.Second)) || !consumed.Before(expires) {
		return [32]byte{}, ErrConflict
	}
	// PostgreSQL instants have microsecond precision. A later revocation
	// requires a fresh review even though the historical certificate remains.
	raw, err := json.Marshal(struct {
		Enrollment                    teardownEnrollmentPin
		PoolSHA256, RequestSHA256     [32]byte
		ExpiresMicros, ConsumedMicros int64
		Revoked                       bool
	}{p, poolHash, requestHash, expires.UnixMicro(), consumed.UnixMicro(), revoked})
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(append([]byte("shapebox/installation-enrollment/v1\x00"), raw...)), nil
}
