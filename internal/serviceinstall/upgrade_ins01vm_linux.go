//go:build linux && integration && ins01vm

package serviceinstall

import (
	"context"
	"os"
	"time"
)

// CheckINS01VMHelper compares both installed services to independent release and
// control-plane pins. This point-in-time probe acquires no owner or DATA lease
// and cannot serve as a genesis, admission, health or settlement witness.
// A refusal reports only a fixed step name, never raw service or process data.
func CheckINS01VMHelper(ctx context.Context, p Plan, agent, generation string) (string, error) {
	if upgradeReviewExpired(ctx) || os.Geteuid() != 0 || !validHash(agent) || !validHash(generation) ||
		ValidatePlan(p) != nil || !p.AutomaticQualification ||
		p.Config.Runtime == nil || p.RuntimeTrust == nil || p.Config.ResourcePolicy == nil || p.Config.ResourceEnvelope {
		return "preflight", ErrRecoveryRequired
	}
	if p.Agent.SHA256 != agent {
		return "agent-pin", ErrRecoveryRequired
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	read := func() (runningUpgradeUnits, string) {
		if p.Config.Installer.EnableService || checkDisabledUpgrade(ctx) != nil {
			return runningUpgradeUnits{}, "startup"
		}
		if requireCurrentUnits(ctx, p, showUpgradeReload) != nil {
			return runningUpgradeUnits{}, "unit-files"
		}
		device, inode, err := runningUpgradeCgroup()
		if err != nil {
			return runningUpgradeUnits{}, "cgroup-root"
		}
		units, err := observeRunningUpgrade(ctx, p, agent)
		if err != nil {
			return runningUpgradeUnits{}, "running-services"
		}
		if units.cgroupDevice != device || units.cgroupInode != inode ||
			units.process.executable.Size != installedUpgradeAgentSize(p) {
			return runningUpgradeUnits{}, "running-identity"
		}
		return units, ""
	}
	before, step := read()
	if step != "" {
		return step, ErrRecoveryRequired
	}
	// Keep both original pidfds across the node-UID GET and the second
	// production observation. A refused pin still requires a stable sample.
	matches := false
	after, err := withRunningProcesses(ctx, before.node.MainPID, before.helper.MainPID, func() (runningUpgradeUnits, error) {
		g, err := runningHelperGeneration(ctx, before.helper.MainPID)
		if err != nil {
			step = "generation-get"
			return runningUpgradeUnits{}, ErrRecoveryRequired
		}
		if !g.Valid() || !g.RestrictedNetwork || g.Generation.HelperSHA256 != agent ||
			g.Generation.BootID != before.bootID || g.Generation.CgroupDevice != before.cgroupDevice ||
			g.Generation.CgroupInode != before.cgroupInode || g.Generation.ResourceEnvelope != nil {
			step = "generation-identity"
			return runningUpgradeUnits{}, ErrRecoveryRequired
		}
		matches = g.SHA256 == generation
		last, failed := read()
		if failed != "" {
			step = failed
			return runningUpgradeUnits{}, ErrRecoveryRequired
		}
		return last, nil
	})
	if err != nil || after != before || upgradeReviewExpired(ctx) {
		if step == "" {
			step = "changed"
		}
		return step, ErrRecoveryRequired
	}
	if !matches {
		return "generation-pin", ErrRecoveryRequired
	}
	return "", nil
}
