//go:build linux && integration && ins01vm && ins01cycle && ins01writer

package serviceinstall

import (
	"context"
	"os"
	"strconv"

	"golang.org/x/sys/unix"
)

// Recheck the exact invocation between full release reads. Each sample
// uses the two original PID watches, the same exclusive worker lock and
// the independent directory watch. There is no timer-based cache.
type ins01WriterMonitor struct {
	live   runningUpgradeUnits
	worker func() bool
	staged bool
}

func (w *ins01InstalledWriter) watch(live runningUpgradeUnits, worker func() bool) bool {
	if w == nil || w.monitor.worker != nil || worker == nil || !worker() || !live.nodeProcess.pinned() || !live.process.pinned() ||
		live.nodeProcess.pid == live.process.pid || live.nodeProcess.pid != live.node.MainPID || live.process.pid != live.helper.MainPID ||
		live.process.digest != ins01CycleAgent || live.nodeProcess.digest != ins01CycleAgent || live.nodeInode == 0 || live.supervisorInode == 0 ||
		live.cgroupDevice == 0 || live.cgroupInode == 0 || !bootPattern.MatchString(live.bootID) ||
		live.nodeProcess.executable != live.process.executable || !live.node.validInvocation() || !live.helper.validInvocation() {
		return false
	}
	w.monitor = ins01WriterMonitor{live: live, worker: worker, staged: w.staged()}
	return true
}

func ins01WriterProcess(ctx context.Context, p upgradeHelperProcess, uid uint32, group string) bool {
	if !p.pinned() || upgradeReviewExpired(ctx) {
		return false
	}
	proc := "/proc/" + strconv.Itoa(p.pid)
	var fs unix.Statfs_t
	var st unix.Stat_t
	if unix.Statfs(proc, &fs) != nil || fs.Type != unix.PROC_SUPER_MAGIC {
		return false
	}
	stat, e1 := boundedMemoryRead(proc + "/stat")
	status, e2 := boundedMemoryRead(proc + "/status")
	membership, e3 := boundedMemoryRead(proc + "/cgroup")
	start, e4 := upgradeProcessStart(p.pid, stat, status, uid)
	return e1 == nil && e2 == nil && e3 == nil && e4 == nil && start == p.start && string(membership) == "0::"+group+"\n" &&
		unix.Stat(proc+"/exe", &st) == nil && interruptedStamp(st) == p.executable && !upgradeReviewExpired(ctx)
}

func (w *ins01InstalledWriter) observe(ctx context.Context, p Plan, digest string) (runningUpgradeUnits, error) {
	return w.monitor.observe(ctx, p, digest)
}

// Match the original hashed executable by name, device, inode, ctime
// and size. The full source review independently rehashes the bytes.
// Never derive new process pins from a changed live unit.
func (m ins01WriterMonitor) observe(ctx context.Context, p Plan, digest string) (runningUpgradeUnits, error) {
	var zero runningUpgradeUnits
	pin := m.live
	if m.worker == nil || upgradeReviewExpired(ctx) || !m.worker() || digest != pin.process.digest || digest != pin.nodeProcess.digest ||
		digest != p.Agent.SHA256 || p.Forwarding != nil {
		return zero, ErrRecoveryRequired
	}
	const path = releaseRoot + "/releases"
	if rootPath(path, true) != nil {
		return zero, ErrRecoveryRequired
	}
	releases, err := os.Open(path)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	defer releases.Close()
	named, err := interruptedAgent(ctx, int(releases.Fd()), digest, false)
	if err != nil || named[1] != pin.process.executable || !rollbackRootMatches(releases, path) {
		return zero, ErrRecoveryRequired
	}
	boot, err := smallText("/proc/sys/kernel/random/boot_id")
	if err != nil || boot != pin.bootID {
		return zero, ErrRecoveryRequired
	}
	obs, err := readRunningUpgradeUnits(ctx, p, boot, ins01PairShow(m.staged, p, showRunningUpgradeUnit))
	if err != nil || obs.helper != pin.helper || obs.node != pin.node || withUpgradeSample(ctx, obs.pinRunningGroups) != nil ||
		!ins01WriterProcess(ctx, pin.process, 0, helperMemoryCgroup+"/supervisor") ||
		!ins01WriterProcess(ctx, pin.nodeProcess, UID, nodeMemoryCgroup) {
		return zero, ErrRecoveryRequired
	}
	obs.process, obs.nodeProcess = pin.process, pin.nodeProcess
	again, err := interruptedAgent(ctx, int(releases.Fd()), digest, false)
	if obs != pin || err != nil || again != named || !rollbackRootMatches(releases, path) || !m.worker() || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	return obs, nil
}

// Around each low-level create, write and sync, bracket a real node-UID
// generation read with fresh systemd, credentials, cgroup and fleet checks.
// The outer claim and the custody handoff still verify the complete source.
func (m ins01WriterMonitor) sample(step context.Context, c *writerJournalClaim, source writerJournalSource, installed Plan) bool {
	if step == nil || c == nil || c.ctx == nil || source.fleet == nil || c.reservation.life == nil || m.worker == nil || m.live.process != c.transport.source.process {
		return false
	}
	v := c.transport
	l := c.reservation.life
	live := func() bool {
		return !upgradeReviewExpired(step) && c.held() && c.reservation.holds(l.forward, v) && l.intact(step) == nil &&
			len(c.binding) == 64 && c.permit.matchedBinding(c.ctx, v, c.ticket) == c.binding && m.worker != nil && m.worker()
	}
	if !live() || requireINS01Current(step, installed, m.staged) != nil {
		return false
	}
	got, err := captureRestoredFleetSource(step, installed, v.scope.reviewed, v.scope.generation,
		runningReportReview{m.observe, runningHelperGeneration},
		func(ctx context.Context, p upgradeHelperProcess) bool {
			return p == v.source.process && p.holdsFleet(ctx, source.fleet.HeldBy)
		}, nodeHealthUsec)
	return err == nil && got.captured >= v.source.captured && got.stageDigest() == v.source.stageDigest() && live()
}
