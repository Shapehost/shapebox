package serviceinstall

import "encoding/json"

// The caller supplies the identity of a release independently confirmed to
// use the acknowledgement-free protocol. Neither a missing file on disk nor
// the absence of compatibility metadata establishes that capability.
type legacyNodeSource struct {
	manifest, agent string
}

func (source legacyNodeSource) matches(pins upgradeHistoryPins, initial upgradeInitialInstall, proof upgradeHistoricalProof, plan upgradeJournalPlan) bool {
	p := proof.Installed
	if !validHash(source.manifest) || !validHash(source.agent) || !pins.sourceWithoutCompat ||
		source.manifest != initial.ManifestSHA256 || source.manifest != pins.manifestSHA256 || source.manifest == plan.Binding.ManifestSHA256 ||
		source.agent != p.Agent.SHA256 || source.agent != proof.Generation.HelperSHA256 || initial.Version != pins.release ||
		proof.Generation.ResourceEnvelope != nil || p.Config.ResourceEnvelope || proof.Compat == nil ||
		!pins.matches(proof.upgradePlanEvidence) || plan.Version != 1 {
		return false
	}
	auth, err := json.Marshal(plan.Authorization)
	if err != nil || validateUpgradePlanAuthority(plan.Binding, auth, proof.upgradePlanEvidence, proof.IntentTime) != nil {
		return false
	}
	// Require the stricter floor even when the last observed stage cannot
	// establish whether the candidate helper started.
	disposition, err := rollbackDisposition(proof, 7)
	if err != nil || disposition != upgradeInspectBackups {
		return false
	}
	_, _, ok := pins.target(proof.upgradePlanEvidence, initial)
	return ok
}
