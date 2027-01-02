package serviceinstall

import (
	"encoding/json"
	"reflect"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// compareRebootGeneration compares a freshly observed restored source with
// the unchanged historical upgrade authority. The caller must independently
// observe this boot and cgroup, bracket the probe with the same live helper,
// and retain recovery exclusion. This comparison alone grants no startup,
// qualification, reporting or recovery authority.
func compareRebootGeneration(proof upgradeHistoricalProof, plan upgradeJournalPlan, current hostruntime.GenerationObservation, bootID string, device, inode uint64) error {
	auth, err := json.Marshal(plan.Authorization)
	if err != nil || plan.Version != 1 || plan.Binding.GenerationSHA256 != proof.Generation.SHA256() ||
		validateUpgradePlanAuthority(plan.Binding, auth, proof.upgradePlanEvidence, proof.IntentTime) != nil {
		return ErrRecoveryRequired
	}
	// This first cold recovery supports only the original policy-only source.
	// Keep the signed history intact; the current boot owns a new cgroup even
	// when its device and inode numbers happen to repeat the old boot's values.
	if proof.Installed.Config.ResourceEnvelope || proof.Generation.ResourceEnvelope != nil || proof.Installed.Forwarding != nil ||
		!bootPattern.MatchString(bootID) || bootID == proof.Generation.BootID || device == 0 || inode == 0 ||
		!current.Valid() || !current.RestrictedNetwork || !current.Generation.ValidQualificationGeneration() {
		return ErrRecoveryRequired
	}
	want := proof.Generation
	want.BootID, want.CgroupDevice, want.CgroupInode = bootID, device, inode
	if !reflect.DeepEqual(current.Generation, want) {
		return ErrRecoveryRequired
	}
	return nil
}
