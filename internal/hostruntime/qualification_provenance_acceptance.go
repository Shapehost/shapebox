package hostruntime

import (
	"github.com/shapehost/shapebox/internal/executiongrant"
	"time"
)

// QualificationProvenanceAcceptance binds a protected capture to one exact
// control-plane accepted receipt. Its scope cannot authorize runtime execution.
type QualificationProvenanceAcceptance struct {
	Version          int       `json:"version"`
	NodeID           string    `json:"node_id"`
	ChallengeID      string    `json:"challenge_id"`
	Epoch            int64     `json:"epoch"`
	GenerationSHA256 string    `json:"generation_sha256"`
	ReceiptSHA256    string    `json:"receipt_sha256"`
	ProvenanceSHA256 string    `json:"provenance_sha256"`
	AcceptedAt       time.Time `json:"accepted_at"`
	ValidUntil       time.Time `json:"valid_until"`
}

func (a QualificationProvenanceAcceptance) Valid() bool {
	return a.Version == 1 && a.NodeID != "" && len(a.NodeID) <= 128 && operationPattern.MatchString(a.ChallengeID) && a.Epoch >= 1 && digestPattern.MatchString(a.GenerationSHA256) && digestPattern.MatchString(a.ReceiptSHA256) && digestPattern.MatchString(a.ProvenanceSHA256) && checkpointTime(a.AcceptedAt) && checkpointTime(a.ValidUntil) && a.ValidUntil.After(a.AcceptedAt) && a.ValidUntil.Sub(a.AcceptedAt) <= 16*time.Minute
}
func (a QualificationProvenanceAcceptance) ValidFor(p QualificationProvenance) bool {
	return a.Valid() && p.Valid() && a.ChallengeID == p.Receipt.OperationID && a.GenerationSHA256 == p.Lane.hash() && a.ReceiptSHA256 == p.ReceiptSHA256 && a.ProvenanceSHA256 == p.SHA256() && !p.Receipt.CompletedAt.After(a.AcceptedAt.Add(5*time.Second))
}
func (a QualificationProvenanceAcceptance) SHA256() string {
	if !a.Valid() {
		return ""
	}
	return checkpointPrelaunchHash("agents-cloud/qualification-provenance-acceptance/v1", a)
}

type AcceptedQualificationProvenance struct {
	Version    int                               `json:"version"`
	Acceptance QualificationProvenanceAcceptance `json:"acceptance"`
	Grant      executiongrant.Grant              `json:"grant"`
}

func (a AcceptedQualificationProvenance) ValidFor(p QualificationProvenance, public string) bool {
	c := a.Acceptance
	return a.Version == 1 && c.ValidFor(p) && !a.Grant.Payload.IssuedAt.Before(c.AcceptedAt) && !a.Grant.Payload.ExpiresAt.After(c.ValidUntil) && executiongrant.VerifyCheckpointFor(public, a.Grant, executiongrant.QualificationProvenanceAcceptScope, c.SHA256(), c.NodeID, c.GenerationSHA256, c.ChallengeID, a.Grant.Payload.IssuedAt) == nil
}
