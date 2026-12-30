//go:build linux && integration && ins01vm

package serviceinstall

import (
	"context"
	"os"
	"strconv"
	"time"

	"golang.org/x/sys/unix"
)

// CheckINS01VMHelper compares an installed helper to independent release and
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
	raw, err := showRunningUpgradeUnit(ctx, helperUnitName)
	if err != nil {
		return "unit-show", ErrRecoveryRequired
	}
	unit, err := parseUpgradeUnitState(raw, helperUnitName, true)
	_, expected, _ := expectedStoppedUnits(p)
	if err != nil {
		return "unit-parse", ErrRecoveryRequired
	}
	expected.MainPID = unit.MainPID
	if unit.ServiceState != expected || unit.control != helperMemoryCgroup || unit.MainPID <= 1 {
		return "unit-state", ErrRecoveryRequired
	}
	pid := unit.MainPID
	fd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		return "pidfd", ErrRecoveryRequired
	}
	defer unix.Close(fd)
	const path = releaseRoot + "/releases"
	if rootPath(path, true) != nil {
		return "root-path", ErrRecoveryRequired
	}
	releases, err := os.Open(path)
	if err != nil {
		return "releases", ErrRecoveryRequired
	}
	defer releases.Close()

	// Keep the original pidfd across the node-UID GET. A live PID alone
	// cannot establish the executable, invocation or cgroup after exec.
	type sample struct {
		process       upgradeHelperProcess
		boot          string
		device, inode uint64
	}
	read := func() (sample, string) {
		if !rollbackRootMatches(releases, path) {
			return sample{}, "release-root"
		}
		if requireCurrentUnits(ctx, p, showUpgradeReload) != nil {
			return sample{}, "unit-files"
		}
		process, err := observeUpgradeHelper(ctx, int(releases.Fd()), pid, agent)
		if err != nil {
			return sample{}, "helper-process"
		}
		if !process.pinned() || process.executable.Size != installedUpgradeAgentSize(p) {
			return sample{}, "agent-size"
		}
		boot, err := smallText("/proc/sys/kernel/random/boot_id")
		if err != nil || !bootPattern.MatchString(boot) {
			return sample{}, "boot"
		}
		member, err := boundedMemoryRead("/proc/" + strconv.Itoa(pid) + "/cgroup")
		if err != nil || string(member) != "0::"+helperMemoryCgroup+"/supervisor\n" {
			return sample{}, "membership"
		}
		device, inode, err := runningUpgradeCgroup()
		if err != nil {
			return sample{}, "cgroup-root"
		}
		if pinActiveHelper(ctx, unit) != nil || !rollbackRootMatches(releases, path) {
			return sample{}, "repin"
		}
		n, err := unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, 0)
		if err != nil || n != 0 || upgradeReviewExpired(ctx) {
			return sample{}, "liveness"
		}
		return sample{process, boot, device, inode}, ""
	}
	before, step := read()
	if step != "" {
		return step, ErrRecoveryRequired
	}
	g, err := runningHelperGeneration(ctx, pid)
	if err != nil {
		return "generation-get", ErrRecoveryRequired
	}
	if !g.Valid() || !g.RestrictedNetwork ||
		g.Generation.HelperSHA256 != agent || g.Generation.BootID != before.boot ||
		g.Generation.CgroupDevice != before.device || g.Generation.CgroupInode != before.inode ||
		g.Generation.ResourceEnvelope != nil {
		return "generation-identity", ErrRecoveryRequired
	}
	if g.SHA256 != generation {
		return "generation-pin", ErrRecoveryRequired
	}
	after, step := read()
	if step != "" {
		return step, ErrRecoveryRequired
	}
	if after != before || upgradeReviewExpired(ctx) {
		return "changed", ErrRecoveryRequired
	}
	return "", nil
}
