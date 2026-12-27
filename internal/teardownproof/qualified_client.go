package teardownproof

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"time"
)

// QualifiedPurpose selects a response domain for one observation. The
// verifier selects its expected domain locally, independent of the reply.
type QualifiedPurpose string

const (
	QualifiedReview   QualifiedPurpose = "review"
	QualifiedPreApply QualifiedPurpose = "pre-apply"
)

// QualifiedClient is the public intersection of a settled Linux client
// and its control-plane records. Times are PostgreSQL Unix microseconds.
// A saved sequence alone is not proof of an accepted heartbeat.
type QualifiedClient struct {
	NodeID, ChallengeID, GenerationSHA256, ReceiptSHA256                           string
	Certificate, CSR, RequestKeySHA256                                             [32]byte
	Sequence, Epoch, IssuedMicros, ExpiresMicros, AcceptedMicros, ValidUntilMicros int64
}

// Valid checks structure only. It does not establish current readiness.
func (c QualifiedClient) Valid() bool {
	return inventoryID.MatchString(c.NodeID) && inventoryID.MatchString(c.ChallengeID) &&
		hexDigest.MatchString(c.GenerationSHA256) && hexDigest.MatchString(c.ReceiptSHA256) &&
		c.Certificate != [32]byte{} && c.CSR != [32]byte{} && c.RequestKeySHA256 != [32]byte{} && c.Sequence > 0 && c.Epoch > 0 &&
		c.IssuedMicros > 0 && c.AcceptedMicros >= c.IssuedMicros && c.AcceptedMicros < c.ExpiresMicros &&
		c.ExpiresMicros-c.IssuedMicros <= (6*time.Minute).Microseconds() &&
		c.ValidUntilMicros > c.AcceptedMicros && c.ValidUntilMicros-c.AcceptedMicros <= (16*time.Minute).Microseconds()
}

// Bind the exact v1 plan commitment and its qualified client under a
// separate domain. A bare v1 commitment cannot satisfy this comparison.
func (r PairedRevalidation) QualifiedPlanCommitment(plan PairedPlan, c QualifiedClient) ([32]byte, error) {
	if !c.Valid() || c.NodeID != r.NodeID || c.GenerationSHA256 != r.GenerationSHA256 ||
		c.ChallengeID != r.QualificationChallengeID || c.ReceiptSHA256 != r.QualificationReceiptSHA256 {
		return [32]byte{}, errors.New("qualified client differs from paired review")
	}
	base, err := r.PlanCommitment(plan)
	if err != nil {
		return [32]byte{}, err
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return [32]byte{}, err
	}
	prefix := append([]byte("shapebox/teardown-qualified-commitment/v1\x00"), base[:]...)
	return sha256.Sum256(append(prefix, raw...)), nil
}

// QualifiedPlanMessage challenges the complete qualified commitment.
// It confers no authority to modify the installation or its archives.
func (r PairedRevalidation) QualifiedPlanMessage(plan PairedPlan, c QualifiedClient, nonce [32]byte) ([]byte, error) {
	return r.qualifiedMessage("shapebox/teardown-qualified-plan/v1\x00", plan, c, nonce)
}

// QualifiedPreApplyMessage requires a distinct response even if a review
// challenged the same record and client with the same nonce. This is a
// freshness observation only. It cannot authorize a teardown.
func (r PairedRevalidation) QualifiedPreApplyMessage(plan PairedPlan, c QualifiedClient, nonce [32]byte) ([]byte, error) {
	return r.qualifiedMessage("shapebox/teardown-qualified-pre-apply/v1\x00", plan, c, nonce)
}

func (r PairedRevalidation) qualifiedMessage(domain string, plan PairedPlan, c QualifiedClient, nonce [32]byte) ([]byte, error) {
	commitment, err := r.QualifiedPlanCommitment(plan, c)
	if err != nil {
		return nil, err
	}
	if nonce == [32]byte{} {
		return nil, errors.New("missing qualified plan challenge")
	}
	prefix := append([]byte(domain), commitment[:]...)
	return append(prefix, nonce[:]...), nil
}
