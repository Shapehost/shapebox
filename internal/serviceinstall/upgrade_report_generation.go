package serviceinstall

import (
	"encoding/json"
	"reflect"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// compareUpgradeReportGeneration checks the class (ii) helper transition.
// The caller must independently verify the exact journal plan, historical
// proof (including the release and intent time), and obtain a fresh probe
// from the replacement helper. This comparison cannot establish freshness,
// service health, or permission to acknowledge a pending report.
func compareUpgradeReportGeneration(plan upgradeJournalPlan, proof upgradeHistoricalProof, observed hostruntime.HostGeneration) error {
	want, err := expectedUpgradeGeneration(plan, proof, false, observed.CgroupInode)
	if err != nil || !observed.ValidQualificationGeneration() || !reflect.DeepEqual(observed, want) {
		return ErrRecoveryRequired
	}
	return nil
}

// compareUpgradeStoppedStack returns the expected full generation digest
// for a later running check. The stack alone cannot prove resource continuity.
// The caller authenticates the journal (including rollback intent if restored)
// and independently brackets the helper, cgroup and stopped resource checks.
func compareUpgradeStoppedStack(plan upgradeJournalPlan, proof upgradeHistoricalProof, restored bool, dev, ino uint64, observed hostruntime.StoppedStackObservation) (string, error) {
	if !observed.Valid() || !proof.Installed.Config.ResourceEnvelope || dev == 0 || dev != proof.Generation.CgroupDevice {
		return "", ErrRecoveryRequired
	}
	want, err := expectedUpgradeGeneration(plan, proof, restored, ino)
	if err != nil || observed.SHA256 != want.StoppedStackSHA256() {
		return "", ErrRecoveryRequired
	}
	return want.SHA256(), nil
}

// Both directions must belong to the same authorized class (ii) transition.
// Only the delegated inode changes on a restored source.
func expectedUpgradeGeneration(plan upgradeJournalPlan, proof upgradeHistoricalProof, restored bool, ino uint64) (hostruntime.HostGeneration, error) {
	auth, err := json.Marshal(plan.Authorization)
	if plan.Version != 1 || err != nil || ino == 0 || ino == proof.Generation.CgroupInode ||
		validateUpgradePlanAuthority(plan.Binding, auth, proof.upgradePlanEvidence, proof.IntentTime) != nil {
		return hostruntime.HostGeneration{}, ErrRecoveryRequired
	}
	want := proof.Generation
	want.CgroupInode = ino
	if restored {
		return want, nil
	}

	// Authority validation requires the full signed artifact set to match
	// the previous one except for the shared helper and node executable.
	// Keep every other field, including the v2 preflight digest, pinned.
	want.HelperSHA256 = plan.Binding.TargetAgentSHA256
	want.Artifacts = &plan.Authorization.Payload.Artifacts
	if want.ResourceEnvelope != nil {
		envelope := *want.ResourceEnvelope
		envelope.NodeExecutableSHA256 = want.HelperSHA256
		want.ResourceEnvelope = &envelope
	}
	return want, nil
}
