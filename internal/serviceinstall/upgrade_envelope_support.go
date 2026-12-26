package serviceinstall

import "strings"

// The independent installation owner pins a reviewed qualification record.
// Its v1 scope requires controlled startup, stopped stack and running
// generation on both releases, marker-free source rollback and a challenged
// candidate limits read. Neither release metadata nor a node reply is a pin.
type envelopeSupport struct {
	reviewedSHA256, evidenceSHA256 string
}

// Fixed-width lowercase digests in source, target, evidence order.
func envelopeReviewDigest(source modernNodeSource, target upgradePlanBinding, evidence string) string {
	return hash([]byte("shapebox/upgrade-envelope-support/v1\x00" + source.manifest + source.agent +
		target.ManifestSHA256 + target.TargetAgentSHA256 + evidence))
}

func (r envelopeSupport) allows(pins upgradeHistoryPins, e upgradePlanEvidence, plan upgradeJournalPlan) bool {
	if !e.Installed.Config.ResourceEnvelope {
		return e.Generation.ResourceEnvelope == nil && r == (envelopeSupport{})
	}
	source := modernNodeSource{pins.manifestSHA256, e.Installed.Agent.SHA256}
	b := plan.Binding
	for _, digest := range []string{source.manifest, source.agent, b.ManifestSHA256, b.TargetAgentSHA256, r.evidenceSHA256, r.reviewedSHA256} {
		if len(digest) != 64 || !validHash(digest) || digest == strings.Repeat("0", 64) {
			return false
		}
	}
	a := plan.Authorization.Payload
	return a.ManifestSHA256 == b.ManifestSHA256 && a.Artifacts.Helper == b.TargetAgentSHA256 &&
		e.Generation.ResourceEnvelope != nil && source.agent != b.TargetAgentSHA256 &&
		source.eligible(pins, e, plan) && checkUpgradeRelease(b, a, e) == nil &&
		r.reviewedSHA256 == envelopeReviewDigest(source, b, r.evidenceSHA256)
}
