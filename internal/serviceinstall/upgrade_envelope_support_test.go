package serviceinstall

import (
	"strings"
	"testing"
)

func TestUpgradeEnvelopeSupport(t *testing.T) {
	// Independently computed from the five 64-byte fields.
	if got := envelopeReviewDigest(modernNodeSource{strings.Repeat("1", 64), strings.Repeat("2", 64)}, upgradePlanBinding{ManifestSHA256: strings.Repeat("3", 64), TargetAgentSHA256: strings.Repeat("4", 64)}, strings.Repeat("5", 64)); got != "b5d1dab6a0b12999d96ee2b9ef571a363296d978a1ee266523718ffaaa04f3f9" {
		t.Fatal("qualification digest format changed")
	}
	f := newUpgradeFixture(t)
	var auth upgradeAuthorization
	if !canonicalUpgradeRecord(string(f.sign(t)), &auth) {
		t.Fatal("authorization")
	}
	source := modernNodeSource{hash([]byte("source manifest")), f.e.Installed.Agent.SHA256}
	evidence := hash([]byte("reviewed qualification evidence"))
	review := envelopeSupport{envelopeReviewDigest(source, f.b, evidence), evidence}
	for _, name := range []string{"qualified", "policy", "policy_with_pin", "missing", "wrong_evidence", "empty_evidence", "zero_evidence", "wrong_review", "legacy", "source_manifest", "source_agent", "helper", "target_manifest", "target_agent", "grant_manifest", "grant_agent", "changed_release", "changed_history", "swapped", "no_generation", "no_config", "no_compat"} {
		t.Run(name, func(t *testing.T) {
			e, r := f.e, review
			plan := upgradeJournalPlan{1, f.b, auth}
			p := upgradeHistoryPins{manifestSHA256: source.manifest, plan: e.Installed.Digest, release: e.InstalledRelease, dataFloor: e.DataFloor}
			switch name {
			case "policy", "policy_with_pin":
				e.Installed.Config.ResourceEnvelope = false
				e.Generation.ResourceEnvelope = nil
				if name == "policy" {
					r = envelopeSupport{}
				}
			case "missing":
				r = envelopeSupport{}
			case "wrong_evidence":
				r.evidenceSHA256 = hash(nil)
			case "empty_evidence":
				r.evidenceSHA256 = ""
			case "zero_evidence":
				r.evidenceSHA256 = strings.Repeat("0", 64)
				r.reviewedSHA256 = envelopeReviewDigest(source, f.b, r.evidenceSHA256)
			case "wrong_review":
				r.reviewedSHA256 = hash(nil)
			case "legacy":
				p.sourceWithoutCompat = true
			case "source_manifest":
				p.manifestSHA256 = hash(nil)
			case "source_agent":
				e.Installed.Agent.SHA256 = hash(nil)
			case "helper":
				e.Generation.HelperSHA256 = hash(nil)
			case "target_manifest":
				plan.Binding.ManifestSHA256 = hash(nil)
			case "target_agent":
				plan.Binding.TargetAgentSHA256 = hash(nil)
			case "grant_manifest":
				plan.Authorization.Payload.ManifestSHA256 = hash(nil)
			case "grant_agent":
				plan.Authorization.Payload.Artifacts.Helper = hash(nil)
			case "changed_release":
				e.Manifest.Archive.Size++
			case "changed_history":
				p.plan = hash(nil)
			case "swapped":
				b := f.b
				b.ManifestSHA256, b.TargetAgentSHA256 = source.manifest, source.agent
				r.reviewedSHA256 = envelopeReviewDigest(modernNodeSource{f.b.ManifestSHA256, f.b.TargetAgentSHA256}, b, evidence)
			case "no_generation":
				e.Generation.ResourceEnvelope = nil
			case "no_config":
				e.Installed.Config.ResourceEnvelope = false
			case "no_compat":
				e.Compat = nil
			}
			if got := r.allows(p, e, plan); got != (name == "qualified" || name == "policy") {
				t.Fatalf("allows = %v", got)
			}
		})
	}
}
