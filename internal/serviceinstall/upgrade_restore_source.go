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

// Independently pin a source release known to implement the controlled
// rollback protocol. Compatibility metadata alone says nothing about it.
// After a completed upgrade the current source can differ from the install.
type modernNodeSource struct {
	manifest, agent string
}

// Before writing the plan there is no intent timestamp. Check the
// authenticated source and both rollback floors without fabricating one.
// The caller must still check the authorization at the actual intent.
func (s modernNodeSource) eligible(pins upgradeHistoryPins, e upgradePlanEvidence, plan upgradeJournalPlan) bool {
	if pins.sourceWithoutCompat || !validHash(s.manifest) || !validHash(s.agent) ||
		s.manifest != pins.manifestSHA256 || s.manifest == plan.Binding.ManifestSHA256 ||
		s.agent != e.Installed.Agent.SHA256 || s.agent != e.Generation.HelperSHA256 || e.Compat == nil ||
		!pins.matches(e) || plan.Version != 1 {
		return false
	}
	// A candidate start can precede its durable record.
	disposition, err := rollbackDisposition(upgradeHistoricalProof{upgradePlanEvidence: e}, 7)
	return err == nil && disposition == upgradeInspectBackups
}

func (s modernNodeSource) matches(pins upgradeHistoryPins, proof upgradeHistoricalProof, plan upgradeJournalPlan) bool {
	if !s.eligible(pins, proof.upgradePlanEvidence, plan) || proof.IntentTime.Before(plan.Authorization.Payload.IssuedAt) {
		return false
	}
	auth, err := json.Marshal(plan.Authorization)
	return err == nil && validateUpgradePlanAuthority(plan.Binding, auth, proof.upgradePlanEvidence, proof.IntentTime) == nil
}
