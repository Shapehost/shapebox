package machines

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
)

const (
	qualifiedIssuerSelectorDomain = "shapebox/teardown-qualified-issuer-selector/v1\x00"
	maxQualifiedSelectorSize      = 4096
)

// Independently provisioned for one qualified installation. The selector
// contains the custodian's public key and the original enrollment pins.
// Its digest must be retained separately from the selector and the request.
type qualifiedIssuerSelector struct {
	Key          [32]byte
	Installation teardownInstallationPins
	Challenge    string
	Enrollment   teardownEnrollmentPin
	Anchor       [32]byte
}

func (s qualifiedIssuerSelector) valid() bool {
	p := s.Enrollment
	return s.Key != [32]byte{} && s.Anchor != [32]byte{} && s.Installation.valid() &&
		commandHash.MatchString(s.Challenge) && commandID.MatchString(p.NodeID) &&
		commandHash.MatchString(p.InstallPlanSHA256) && commandHash.MatchString(p.GenerationSHA256) &&
		reviewIdentity.MatchString(p.Issuer) && commandID.MatchString(p.TicketID) &&
		commandHash.MatchString(p.CSRSHA256) && p.TTLSeconds >= 60 && p.TTLSeconds <= 3600 &&
		p.Certificate != [32]byte{} && commandID.MatchString(p.ChallengeID) && commandHash.MatchString(p.ReceiptSHA256)
}

func (s qualifiedIssuerSelector) encode() ([]byte, [32]byte, error) {
	if !s.valid() {
		return nil, [32]byte{}, ErrConflict
	}
	body, err := json.Marshal(s)
	if err != nil || len(body) > maxQualifiedSelectorSize-len(qualifiedIssuerSelectorDomain) {
		return nil, [32]byte{}, ErrConflict
	}
	raw := append([]byte(qualifiedIssuerSelectorDomain), body...)
	return raw, sha256.Sum256(raw), nil
}

func decodeQualifiedIssuerSelector(raw []byte, pin [32]byte) (qualifiedIssuerSelector, error) {
	var s qualifiedIssuerSelector
	if len(raw) > maxQualifiedSelectorSize || pin == [32]byte{} ||
		!bytes.HasPrefix(raw, []byte(qualifiedIssuerSelectorDomain)) || sha256.Sum256(raw) != pin ||
		json.Unmarshal(raw[len(qualifiedIssuerSelectorDomain):], &s) != nil {
		return qualifiedIssuerSelector{}, ErrConflict
	}
	// Reject alternate spellings, duplicate fields and truncated arrays.
	canonical, _, err := s.encode()
	if err != nil || !bytes.Equal(raw, canonical) {
		return qualifiedIssuerSelector{}, ErrConflict
	}
	return s, nil
}

// custodyProof validates the anchor and separates the custodian key from
// all issuer roles. The issuer must still recompute the signed enrollment
// digest from the ticket inside its own SQL snapshot.
func (s qualifiedIssuerSelector) matches(a pairedIssuerAnchor) bool {
	if !s.valid() {
		return false
	}
	proof, err := a.custodyProof(s.Key)
	p, r := s.Enrollment, a.Expected
	return err == nil && proof.Anchor == s.Anchor && proof.Installation == s.Installation &&
		proof.Challenge == s.Challenge && p.NodeID == r.NodeID && p.InstallPlanSHA256 == r.InstallPlanSHA256 &&
		p.GenerationSHA256 == r.GenerationSHA256 && p.ChallengeID == r.QualificationChallengeID &&
		p.ReceiptSHA256 == r.QualificationReceiptSHA256
}
