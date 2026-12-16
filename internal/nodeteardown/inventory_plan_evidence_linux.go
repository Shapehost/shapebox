package nodeteardown

import (
	"crypto/ed25519"
	"crypto/sha256"

	"github.com/shapehost/shapebox/internal/teardownproof"
)

// Private comparison between two independently refreshed locked reviews.
// The canonical plan covers the journal, host, workspace identity, request
// and graph. The approval digest also binds the issuer's installation pins.
// Equality alone cannot prove freshness and never grants apply authority.
type pairedPlanEvidence struct {
	plan, body, signature [32]byte
	authority             teardownproof.PairedRevalidation
	responseKey           [ed25519.PublicKeySize]byte
}

func (r pairedInventoryReview) planEvidence(candidate Plan) (pairedPlanEvidence, error) {
	e := r.pairedAuthority
	j := candidate.Install
	if !r.paired || r.checkpointSHA256 != "" || r.responseKey == [32]byte{} || r.responseKey == e.InventoryKey ||
		e.NodeID != candidate.CP.NodeID || e.InstallPlanSHA256 != j.PlanDigest || j.Shape != ShapeComplete ||
		!hexDigest.MatchString(j.InstallPlanFileSHA256) || !hexDigest.MatchString(j.IntentSHA256) || !hexDigest.MatchString(j.CompleteSHA256) ||
		e.ExportSHA256 != r.preview.ExportSHA256 || len(r.signed.Body) > 4<<20 || FileSHA256(r.signed.Body) != e.ExportSHA256 ||
		!ed25519.Verify(e.InventoryKey[:], r.signed.Body, r.signed.Signature) || !r.matchesPlan(candidate) {
		return pairedPlanEvidence{}, errInventoryPreview
	}
	raw, err := Encode(candidate)
	if err != nil {
		return pairedPlanEvidence{}, errInventoryPreview
	}
	return pairedPlanEvidence{plan: sha256.Sum256(raw), body: sha256.Sum256(r.signed.Body), signature: sha256.Sum256(r.signed.Signature), authority: e, responseKey: r.responseKey}, nil
}
