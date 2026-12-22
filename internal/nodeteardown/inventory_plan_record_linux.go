package nodeteardown

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"

	"github.com/shapehost/shapebox/internal/teardownproof"
)

// Private review record. Keep the signed history and administrator
// identities out of the file. The caller must independently retain the
// whole-file pin and reconstruct the review under the current DATA lock.
const pairedRecordHeader = "shapebox/teardown-paired-record/v1\x00"
const pairedRecordOffset = len(pairedRecordHeader) + sha256.Size
const maxPairedRecordBytes = pairedRecordOffset + MaxPlanBytes

func encodePairedRecord(candidate Plan, retained pairedPlanEvidence) ([]byte, error) {
	b := retained.binding
	a := retained.authority
	j := candidate.Install
	if !candidate.Applicable || candidate.Version != PlanVersion || candidate.Kind != PlanKind || candidate.Scope != PlanScope ||
		candidate.CP.NodeID != a.NodeID || j.Shape != ShapeComplete || j.PlanDigest != a.InstallPlanSHA256 ||
		j.InstallPlanFileSHA256 != hex.EncodeToString(b.PlanFile[:]) || j.IntentSHA256 != hex.EncodeToString(b.Intent[:]) ||
		j.CompleteSHA256 != hex.EncodeToString(b.Complete[:]) || candidate.checkRetention() != nil {
		return nil, errInventoryPreview
	}
	evidence := inventoryWorkspaceEvidence(hex.EncodeToString(b.Request[:]), hex.EncodeToString(b.Graph[:]))
	matches := 0
	for _, o := range candidate.Objects {
		if o.Class == ClassRuntime && o.Disposition == DispositionRetain && o.Evidence == evidence {
			matches++
		}
	}
	if matches != 1 {
		return nil, errInventoryPreview
	}
	pin, err := a.PlanCommitment(b)
	if err != nil {
		return nil, errInventoryPreview
	}
	raw, err := Encode(candidate)
	if err != nil || sha256.Sum256(raw) != b.Plan {
		return nil, errInventoryPreview
	}
	out := make([]byte, 0, pairedRecordOffset+len(raw))
	out = append(out, pairedRecordHeader...)
	out = append(out, pin[:]...)
	return append(out, raw...), nil
}

func decodePairedRecord(raw []byte, expected [32]byte, retained pairedPlanEvidence) (Plan, error) {
	candidate, err := pairedRecordCandidate(raw, expected)
	if err != nil {
		return Plan{}, errInventoryPreview
	}
	if !matchesPairedRecord(raw, candidate, retained) {
		return Plan{}, errInventoryPreview
	}
	return candidate, nil
}

// A matching external file pin permits parsing only. The parsed plan
// remains untrusted until the fresh locked comparison succeeds.
func pairedRecordCandidate(raw []byte, expected [32]byte) (Plan, error) {
	if len(raw) <= pairedRecordOffset || len(raw) > maxPairedRecordBytes || expected == [32]byte{} ||
		!bytes.HasPrefix(raw, []byte(pairedRecordHeader)) || sha256.Sum256(raw) != expected {
		return Plan{}, errInventoryPreview
	}
	candidate, err := Decode(raw[pairedRecordOffset:])
	if err != nil {
		return Plan{}, errInventoryPreview
	}
	return candidate, nil
}

func (p *planner) reopenPairedRecord(raw []byte, expected [32]byte, original teardownproof.Installation) (Plan, pairedPlanEvidence, error) {
	if p == nil || p.pairedOutput == nil || p.pairedOutput.root == nil || p.blockedDigest != p.pairedOutput.review.blockedDigest {
		return Plan{}, pairedPlanEvidence{}, errInventoryPreview
	}
	candidate, err := pairedRecordCandidate(raw, expected)
	if err != nil || !p.pairedInstallationMatches(candidate, original) {
		return Plan{}, pairedPlanEvidence{}, errInventoryPreview
	}
	fresh, err := p.pairedOutput.review.planEvidence(candidate, original)
	if err != nil {
		return Plan{}, pairedPlanEvidence{}, errInventoryPreview
	}
	if !matchesPairedRecord(raw, candidate, fresh) || !p.pairedInstallationMatches(candidate, original) {
		return Plan{}, pairedPlanEvidence{}, errInventoryPreview
	}
	return candidate, fresh, nil
}

func matchesPairedRecord(raw []byte, candidate Plan, retained pairedPlanEvidence) bool {
	canonical, err := encodePairedRecord(candidate, retained)
	return err == nil && bytes.Equal(raw, canonical)
}
