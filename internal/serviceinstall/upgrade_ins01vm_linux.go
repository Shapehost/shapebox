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
func CheckINS01VMHelper(ctx context.Context, p Plan, agent, generation string) error {
	if upgradeReviewExpired(ctx) || os.Geteuid() != 0 || !validHash(agent) || !validHash(generation) ||
		ValidatePlan(p) != nil || p.Agent.SHA256 != agent || !p.AutomaticQualification ||
		p.Config.Runtime == nil || p.RuntimeTrust == nil || p.Config.ResourcePolicy == nil || p.Config.ResourceEnvelope {
		return ErrRecoveryRequired
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	raw, err := showRunningUpgradeUnit(ctx, helperUnitName)
	if err != nil {
		return ErrRecoveryRequired
	}
	unit, err := parseUpgradeUnitState(raw, helperUnitName, true)
	_, expected, _ := expectedStoppedUnits(p)
	expected.MainPID = unit.MainPID
	if err != nil || unit.ServiceState != expected || unit.control != helperMemoryCgroup || unit.MainPID <= 1 {
		return ErrRecoveryRequired
	}
	pid := unit.MainPID
	fd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		return ErrRecoveryRequired
	}
	defer unix.Close(fd)
	const path = releaseRoot + "/releases"
	if rootPath(path, true) != nil {
		return ErrRecoveryRequired
	}
	releases, err := os.Open(path)
	if err != nil {
		return ErrRecoveryRequired
	}
	defer releases.Close()

	// Keep the original pidfd across the node-UID GET. A live PID alone
	// cannot establish the executable, invocation or cgroup after exec.
	type sample struct {
		process       upgradeHelperProcess
		boot          string
		device, inode uint64
	}
	read := func() (sample, error) {
		if !rollbackRootMatches(releases, path) || requireCurrentUnits(ctx, p, showUpgradeReload) != nil {
			return sample{}, ErrRecoveryRequired
		}
		process, err := observeUpgradeHelper(ctx, int(releases.Fd()), pid, agent)
		if err != nil || !process.pinned() || process.executable.Size != installedUpgradeAgentSize(p) {
			return sample{}, ErrRecoveryRequired
		}
		boot, err := smallText("/proc/sys/kernel/random/boot_id")
		if err != nil || !bootPattern.MatchString(boot) {
			return sample{}, ErrRecoveryRequired
		}
		member, err := boundedMemoryRead("/proc/" + strconv.Itoa(pid) + "/cgroup")
		if err != nil || string(member) != "0::"+helperMemoryCgroup+"/supervisor\n" {
			return sample{}, ErrRecoveryRequired
		}
		device, inode, err := runningUpgradeCgroup()
		if err != nil || pinActiveHelper(ctx, unit) != nil || !rollbackRootMatches(releases, path) {
			return sample{}, ErrRecoveryRequired
		}
		n, err := unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, 0)
		if err != nil || n != 0 || upgradeReviewExpired(ctx) {
			return sample{}, ErrRecoveryRequired
		}
		return sample{process, boot, device, inode}, nil
	}
	before, err := read()
	if err != nil {
		return ErrRecoveryRequired
	}
	g, err := runningHelperGeneration(ctx, pid)
	if err != nil || !g.Valid() || !g.RestrictedNetwork || g.SHA256 != generation ||
		g.Generation.HelperSHA256 != agent || g.Generation.BootID != before.boot ||
		g.Generation.CgroupDevice != before.device || g.Generation.CgroupInode != before.inode ||
		g.Generation.ResourceEnvelope != nil {
		return ErrRecoveryRequired
	}
	if after, err := read(); err != nil || after != before || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	return nil
}
