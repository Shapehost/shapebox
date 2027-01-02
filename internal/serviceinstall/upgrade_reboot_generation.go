package serviceinstall

import (
	"encoding/json"
	"reflect"
	"slices"
	"strconv"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/installer"
)

// compareRebootGeneration compares a freshly observed restored source with
// the unchanged historical upgrade authority. The caller must independently
// observe this boot and cgroup, bracket the probe with the same live helper,
// and retain recovery exclusion. This comparison alone grants no startup,
// qualification, reporting or recovery authority.
func compareRebootGeneration(proof upgradeHistoricalProof, plan upgradeJournalPlan, current hostruntime.GenerationObservation, bootID string, device, inode uint64) error {
	return compareRebootGenerationPolicy(proof, plan, current, bootID, device, inode, nil)
}

type rebootGenerationPolicy struct {
	preflight string
	mount     uint64
}

// The cold observer supplies the exact restored preflight and the DATA mount
// measured through the pinned helper's root. Never use a policy or mount
// reported by the helper to construct the expected generation.
func compareRebootGenerationAtMount(proof upgradeHistoricalProof, plan upgradeJournalPlan, current hostruntime.GenerationObservation, bootID string, device, inode uint64, preflight string, mount uint64) error {
	return compareRebootGenerationPolicy(proof, plan, current, bootID, device, inode, &rebootGenerationPolicy{preflight, mount})
}

func compareRebootGenerationPolicy(proof upgradeHistoricalProof, plan upgradeJournalPlan, current hostruntime.GenerationObservation, bootID string, device, inode uint64, policy *rebootGenerationPolicy) error {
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
	if policy != nil {
		digest, err := rebootPreflightPolicy(proof, policy.preflight, policy.mount)
		if err != nil {
			return ErrRecoveryRequired
		}
		want.PreflightPolicySHA256 = digest
	}
	if !reflect.DeepEqual(current.Generation, want) {
		return ErrRecoveryRequired
	}
	return nil
}

// First reconstruct the original policy from the independently pinned source
// bytes and historical host. Only its mount ID may change for this comparison;
// all policy inputs and every other generation field remain exact.
func rebootPreflightPolicy(proof upgradeHistoricalProof, preflight string, mount uint64) (string, error) {
	if mount == 0 || len(preflight) == 0 || len(preflight) > maxJSON || !matchesSourcePolicy(proof.upgradePlanEvidence, []byte(preflight)) {
		return "", ErrRecoveryRequired
	}
	var cfg installer.Config
	if decode([]byte(preflight), &cfg) != nil {
		return "", ErrRecoveryRequired
	}
	expected := proof.Host
	expected.MountID = strconv.FormatUint(mount, 10)
	expected.Artifacts = slices.Clone(proof.Host.Artifacts)
	for i, artifact := range expected.Artifacts {
		if artifact.Kind == "node-agent" {
			expected.Artifacts[i].Path = installer.SelfNodeAgentPath(proof.Installed.Agent.SHA256)
		}
	}
	digest, err := installer.PreflightPolicyDigest(cfg, expected, proof.Installed.Agent.SHA256)
	if err != nil {
		return "", ErrRecoveryRequired
	}
	return digest, nil
}
