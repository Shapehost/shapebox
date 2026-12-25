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
	auth, err := json.Marshal(plan.Authorization)
	if plan.Version != 1 || err != nil ||
		validateUpgradePlanAuthority(plan.Binding, auth, proof.upgradePlanEvidence, proof.IntentTime) != nil ||
		!observed.ValidQualificationGeneration() || observed.CgroupInode == 0 || observed.CgroupInode == proof.Generation.CgroupInode {
		return ErrRecoveryRequired
	}

	// Authority validation requires the full signed artifact set to match
	// the previous one except for the shared helper and node executable.
	// Keep every other field, including the v2 preflight digest, pinned.
	want := proof.Generation
	want.CgroupInode = observed.CgroupInode
	want.HelperSHA256 = plan.Binding.TargetAgentSHA256
	want.Artifacts = &plan.Authorization.Payload.Artifacts
	if want.ResourceEnvelope != nil {
		envelope := *want.ResourceEnvelope
		envelope.NodeExecutableSHA256 = want.HelperSHA256
		want.ResourceEnvelope = &envelope
	}
	if !reflect.DeepEqual(observed, want) {
		return ErrRecoveryRequired
	}
	return nil
}
