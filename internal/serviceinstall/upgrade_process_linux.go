package serviceinstall

import (
	"context"
	"os"
	"regexp"
	"strconv"
	"time"

	"golang.org/x/sys/unix"
)

// reviewStoppedUpgradeLocked samples the host in its original PID and mount
// namespaces. The caller holds DATA and supplies the independent intent pin.
// The CLI probes as the node account. This never authorizes a restart.
func reviewStoppedUpgradeLocked(ctx context.Context, root *os.File, prior upgradeReplayHistory, tail upgradeInterruptedTail, original upgradeHelperProcess) error {
	var plan upgradeJournalPlan
	if !canonicalUpgradeRecord(tail.Records["plan.json"], &plan) {
		return ErrRecoveryRequired
	}
	digest := tail.Proof.Generation.HelperSHA256
	if _, started := tail.Records["helper_started.json"]; started {
		digest = plan.Binding.TargetAgentSHA256
	}
	observe := func(ctx context.Context) (stoppedUpgradeUnits, error) {
		return observeStoppedUpgrade(ctx, digest, tail.Proof.Installed)
	}
	return (upgradeResourceReview{probe: installedWorkspaceProbe(tail.Proof.Installed), original: original, observe: observe, clock: time.Now}).review(ctx, root, prior, tail)
}

// Only the helper is running while the node is stopped. Neither the
// inactive node nor the forwarding oneshot has a live process to pin.
func showForwardUpgradeUnit(ctx context.Context, unit string) ([]byte, error) {
	if unit == helperUnitName {
		return showRunningUpgradeUnit(ctx, unit)
	}
	return showUpgradeUnit(ctx, unit)
}

func readForwardUnits(ctx context.Context, installed Plan, show func(context.Context, string) ([]byte, error)) (stoppedUpgradeUnits, error) {
	var o stoppedUpgradeUnits
	if upgradeReviewExpired(ctx) || show == nil {
		return stoppedUpgradeUnits{}, ErrRecoveryRequired
	}
	for _, unit := range []struct {
		name string
		dst  *upgradeUnitObservation
	}{
		{nodeUnitName, &o.node},
		{helperUnitName, &o.helper},
		{networkUnitName, &o.forwarding},
	} {
		if unit.name == networkUnitName && installed.Forwarding == nil {
			continue
		}
		raw, err := show(ctx, unit.name)
		if err != nil || upgradeReviewExpired(ctx) {
			return stoppedUpgradeUnits{}, ErrRecoveryRequired
		}
		*unit.dst, err = parseUpgradeUnitState(raw, unit.name, unit.name == helperUnitName)
		if err != nil {
			return stoppedUpgradeUnits{}, ErrRecoveryRequired
		}
	}
	if !o.validServices(installed, o.helper.MainPID) {
		return stoppedUpgradeUnits{}, ErrRecoveryRequired
	}
	return o, nil
}

var upgradeReleaseDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)

func observeStoppedUpgrade(ctx context.Context, digest string, installed Plan) (stoppedUpgradeUnits, error) {
	if !upgradeReleaseDigest.MatchString(digest) {
		return stoppedUpgradeUnits{}, ErrRecoveryRequired
	}
	o, err := readForwardUnits(ctx, installed, showForwardUpgradeUnit)
	if err != nil {
		return stoppedUpgradeUnits{}, refuseAdmission(ctx, "child-stop-units")
	}
	if o.bootID, err = smallText("/proc/sys/kernel/random/boot_id"); err != nil {
		return stoppedUpgradeUnits{}, ErrRecoveryRequired
	}
	mem, err := boundedMemoryRead("/proc/meminfo")
	if err != nil {
		return stoppedUpgradeUnits{}, ErrRecoveryRequired
	}
	o.meminfo = string(mem)
	// Keep ControlGroup= when systemd has removed the stopped node cgroup.
	props, err := command(ctx, "/usr/bin/systemctl", "show", nodeUnitName, "--all", "--no-pager", "--property=MainPID,ControlGroup,MemoryMax,MemorySwapMax")
	if err != nil {
		return stoppedUpgradeUnits{}, ErrRecoveryRequired
	}
	o.nodeMemory = string(props)
	const path = releaseRoot + "/releases"
	if rootPath(path, true) != nil {
		return stoppedUpgradeUnits{}, ErrRecoveryRequired
	}
	releases, err := os.Open(path)
	if err != nil {
		return stoppedUpgradeUnits{}, ErrRecoveryRequired
	}
	defer releases.Close()
	o.process, err = observeUpgradeHelper(ctx, int(releases.Fd()), o.helper.MainPID, digest)
	if err != nil {
		return stoppedUpgradeUnits{}, refuseAdmission(ctx, "child-stop-process")
	}
	confirmed, err := confirmForwardUnits(ctx, installed, o, showForwardUpgradeUnit)
	if err != nil || pinActiveHelper(ctx, confirmed.helper) != nil {
		return stoppedUpgradeUnits{}, refuseAdmission(ctx, "child-stop-pin")
	}
	return confirmed, nil
}

// Hashing the helper can take long enough for a new job or a service
// transition to invalidate the observations made before the hash.
func confirmForwardUnits(ctx context.Context, installed Plan, before stoppedUpgradeUnits, show func(context.Context, string) ([]byte, error)) (stoppedUpgradeUnits, error) {
	after, err := readForwardUnits(ctx, installed, show)
	if err != nil {
		return stoppedUpgradeUnits{}, refuseAdmission(ctx, "child-stop-confirm")
	}
	if after.node != before.node || after.helper != before.helper || after.forwarding != before.forwarding {
		return stoppedUpgradeUnits{}, stoppedDrift(ctx, before, after)
	}
	return before, nil
}

// A pidfd detects exit and reuse during the hash. It does not prevent exec,
// so compare the kernel executable identity and credentials on both sides.
func observeUpgradeHelper(ctx context.Context, releases, pid int, digest string) (upgradeHelperProcess, error) {
	return observeUpgradeProcess(ctx, releases, pid, digest, 0)
}

func observeUpgradeProcess(ctx context.Context, releases, pid int, digest string, uid uint32) (upgradeHelperProcess, error) {
	var zero upgradeHelperProcess
	if upgradeReviewExpired(ctx) || pid <= 1 || pid > 1<<31-1 || !validHash(digest) {
		return zero, ErrRecoveryRequired
	}
	fd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	defer unix.Close(fd)
	proc := "/proc/" + strconv.Itoa(pid)
	var fs unix.Statfs_t
	if unix.Statfs(proc, &fs) != nil || fs.Type != unix.PROC_SUPER_MAGIC {
		return zero, ErrRecoveryRequired
	}
	var start uint64
	var executable upgradeJournalStamp
	for pass := range 2 {
		var st unix.Stat_t
		stat, e1 := boundedMemoryRead(proc + "/stat")
		status, e2 := boundedMemoryRead(proc + "/status")
		ticks, e3 := upgradeProcessStart(pid, stat, status, uid)
		if e1 != nil || e2 != nil || e3 != nil || unix.Stat(proc+"/exe", &st) != nil {
			return zero, ErrRecoveryRequired
		}
		if n, err := unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, 0); err != nil || n != 0 || upgradeReviewExpired(ctx) {
			return zero, ErrRecoveryRequired
		}
		if pass == 0 {
			start, executable = ticks, interruptedStamp(st)
			files, err := interruptedAgent(ctx, releases, digest, true)
			if err != nil || files[1] != executable {
				return zero, ErrRecoveryRequired
			}
		} else if ticks != start || interruptedStamp(st) != executable {
			return zero, ErrRecoveryRequired
		}
	}
	return upgradeHelperProcess{pid: pid, start: start, digest: digest, executable: executable}, nil
}

// holdsFleet checks a previously hashed process. Compare credentials,
// start time and executable on both sides of the descriptor scan.
func (p upgradeHelperProcess) holdsFleet(ctx context.Context, heldBy func(context.Context, int) bool) bool {
	if !p.pinned() || heldBy == nil || upgradeReviewExpired(ctx) {
		return false
	}
	proc := "/proc/" + strconv.Itoa(p.pid)
	matches := func() bool {
		stat, e1 := boundedMemoryRead(proc + "/stat")
		status, e2 := boundedMemoryRead(proc + "/status")
		ticks, e3 := upgradeHelperStart(p.pid, stat, status)
		var st unix.Stat_t
		return e1 == nil && e2 == nil && e3 == nil && ticks == p.start && unix.Stat(proc+"/exe", &st) == nil &&
			interruptedStamp(st) == p.executable && !upgradeReviewExpired(ctx)
	}
	return matches() && heldBy(ctx, p.pid) && matches()
}
