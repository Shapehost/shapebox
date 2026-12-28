package serviceinstall

// UpgradeProbeCommand names the only private CLI commands the installer
// may re-execute as the node account.
type UpgradeProbeCommand string

const (
	UpgradeProbeCandidateLimits UpgradeProbeCommand = "__upgrade-helper-candidate-limits"
	UpgradeProbeSnapshot        UpgradeProbeCommand = "__stopped-helper-probe"
	UpgradeProbeGeneration      UpgradeProbeCommand = "__upgrade-helper-generation"
	UpgradeProbeStoppedStack    UpgradeProbeCommand = "__upgrade-helper-stopped-stack"
)

func (c UpgradeProbeCommand) Valid() bool {
	switch c {
	case UpgradeProbeCandidateLimits, UpgradeProbeSnapshot, UpgradeProbeGeneration, UpgradeProbeStoppedStack:
		return true
	}
	return false
}
