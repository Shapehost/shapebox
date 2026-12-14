package hostruntime

import (
	"bytes"
	"encoding/json"
)

// Verify the historical signature at grant issuance, as in the fleet lookup.
// Require both original lane records, even though retention may legitimately
// have retired an intent or an entire operation by now.
func acceptedGenerationDigest(profile Profile, nodeID, public, challengeID, receiptSHA256 string, p QualificationProvenance, a AcceptedQualificationProvenance, command, receipt []byte) (string, error) {
	if a.Acceptance.NodeID != nodeID || a.Acceptance.ChallengeID != challengeID || a.Acceptance.ReceiptSHA256 != receiptSHA256 ||
		p.Root.ProfileSHA256 != profileHash(profile) || p.Lane.ProfileSHA256 != profileHash(qualificationLaneProfile(profile)) ||
		!a.ValidFor(p, public) {
		return "", ErrRecoveryRequired
	}
	r := p.Receipt
	expected, err := json.Marshal(intent{OperationID: r.OperationID, GenerationSHA256: r.GenerationSHA256, ProfileSHA256: r.ProfileSHA256, StartedAt: r.StartedAt})
	if err != nil || !bytes.Equal(command, expected) {
		return "", ErrRecoveryRequired
	}
	expected, err = json.Marshal(r)
	if err != nil || !bytes.Equal(receipt, expected) {
		return "", ErrRecoveryRequired
	}
	return a.Acceptance.GenerationSHA256, nil
}
