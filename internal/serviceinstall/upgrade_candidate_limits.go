package serviceinstall

import (
	"strconv"
	"strings"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// A different complete set of class (ii) guest limits is distinguishable
// from missing evidence. Neither result authorizes a service operation.
// The caller must independently bind the challenge to one live helper.
func incompatibleCandidateLimits(plan upgradeJournalPlan, proof upgradeHistoricalProof, dev, ino uint64, challenge string, got hostruntime.CandidateLimits) (bool, error) {
	if !got.Answers(challenge) {
		return false, ErrRecoveryRequired
	}
	if _, err := compareUpgradeStoppedStack(plan, proof, false, dev, ino, got.Stack); err != nil {
		return false, ErrRecoveryRequired
	}
	// Class (ii) preserves the source profile. Compute the expected values
	// independently of the candidate's cgroup writer.
	shape := proof.Generation.EffectiveRuntimeProfile()
	if !shape.Valid() || got.ProfileSHA256 != shape.SHA256() {
		return false, ErrRecoveryRequired
	}
	memory, memOK := candidateLimitUnits(got.MemoryMax, 1<<20)
	quota, periodOK := strings.CutSuffix(got.CPUMax, " 100000")
	cpus, cpuOK := candidateLimitUnits(quota, 100000)
	pids, pidsOK := candidateLimitUnits(got.PidsMax, 1)
	if !memOK || !periodOK || !cpuOK || !pidsOK || memory < 256 || memory > 131072 || cpus < 1 || cpus > 16 || pids < 16 || pids > 65536 {
		return false, ErrRecoveryRequired
	}
	return memory != shape.MemoryBudgetMiB() || cpus != shape.VCPUs || pids != shape.PidsMax, nil
}

func candidateLimitUnits(raw string, unit int64) (int64, bool) {
	v, err := strconv.ParseInt(raw, 10, 64)
	return v / unit, err == nil && v > 0 && v%unit == 0 && strconv.FormatInt(v, 10) == raw
}
