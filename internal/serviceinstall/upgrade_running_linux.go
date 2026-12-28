package serviceinstall

import (
	"context"
	"os"
	"strconv"

	"golang.org/x/sys/unix"
)

const activeServiceProperties = upgradeUnitProperties + ",Result,NRestarts,InvocationID,ExecMainStartTimestampMonotonic"

// A manual start can reset NRestarts. Pin the invocation and start time
// across both samples even if systemd reports zero automatic restarts.
func (u upgradeUnitObservation) validInvocation() bool {
	return upgradeID.MatchString(u.invocation) && u.invocation != "00000000000000000000000000000000" &&
		u.started > 0 && u.started <= u.changed
}

// Pin the active helper invocation across stopped-node and running-node
// observations. A matching PID alone cannot exclude a restart.
func pinActiveHelper(ctx context.Context, helper *upgradeUnitObservation) error {
	raw, err := command(ctx, "/usr/bin/systemctl", "show", helperUnitName, "--all", "--no-pager", "--property="+activeServiceProperties)
	if err != nil || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	return bindActiveHelper(helper, raw)
}

func bindActiveHelper(helper *upgradeUnitObservation, raw []byte) error {
	sample, err := parseUpgradeUnitState(raw, helperUnitName, true)
	if err != nil || helper == nil || sample.MainPID <= 1 || sample.ActiveState != "active" || sample.SubState != "running" || sample.control != helperMemoryCgroup {
		return ErrRecoveryRequired
	}
	prior := sample
	prior.started, prior.invocation = 0, ""
	if prior != *helper {
		return ErrRecoveryRequired
	}
	*helper = sample
	return nil
}

func showRunningUpgradeUnit(ctx context.Context, unit string) ([]byte, error) {
	if unit != nodeUnitName {
		return showUpgradeUnit(ctx, unit)
	}
	return command(ctx, "/usr/bin/systemctl", "show", unit, "--all", "--no-pager", "--property="+activeServiceProperties)
}

// Preserve both process identities across a generation GET. The caller
// holds DATA and excludes service and namespace changes throughout.
type runningUpgradeUnits struct {
	node, helper, forwarding  upgradeUnitObservation
	process, nodeProcess      upgradeHelperProcess
	bootID                    string
	cgroupDevice, cgroupInode uint64
}

func observeRunningUpgrade(ctx context.Context, installed Plan, digest string) (runningUpgradeUnits, error) {
	const path = releaseRoot + "/releases"
	if upgradeReviewExpired(ctx) || os.Geteuid() != 0 || !upgradeReleaseDigest.MatchString(digest) ||
		installed.Agent.SHA256 != digest || rootPath(path, true) != nil {
		return runningUpgradeUnits{}, ErrRecoveryRequired
	}
	releases, err := os.Open(path)
	if err != nil {
		return runningUpgradeUnits{}, ErrRecoveryRequired
	}
	defer releases.Close()
	read := func() (runningUpgradeUnits, error) {
		if !rollbackRootMatches(releases, path) {
			return runningUpgradeUnits{}, ErrRecoveryRequired
		}
		boot, err := smallText("/proc/sys/kernel/random/boot_id")
		if err != nil {
			return runningUpgradeUnits{}, ErrRecoveryRequired
		}
		o, err := readRunningUpgradeUnits(ctx, installed, boot, showRunningUpgradeUnit)
		if err != nil {
			return runningUpgradeUnits{}, ErrRecoveryRequired
		}
		// Memory policy is optional. Verify membership even when the
		// installer's memory checks would skip a service.
		for _, member := range []struct {
			pid   int
			group string
		}{
			{o.node.MainPID, nodeMemoryCgroup},
			{o.helper.MainPID, helperMemoryCgroup + "/supervisor"},
		} {
			raw, err := boundedMemoryRead("/proc/" + strconv.Itoa(member.pid) + "/cgroup")
			if err != nil || string(raw) != "0::"+member.group+"\n" {
				return runningUpgradeUnits{}, ErrRecoveryRequired
			}
		}
		o.cgroupDevice, o.cgroupInode, err = runningUpgradeCgroup()
		if err != nil || upgradeReviewExpired(ctx) {
			return runningUpgradeUnits{}, ErrRecoveryRequired
		}
		return o, nil
	}
	first, err := read()
	if err != nil {
		return runningUpgradeUnits{}, ErrRecoveryRequired
	}
	health, err := inspectHealthy(ctx, installed, "")
	if err != nil {
		return runningUpgradeUnits{}, ErrRecoveryRequired
	}
	fd := int(releases.Fd())
	helper, err := observeUpgradeHelper(ctx, fd, first.helper.MainPID, digest)
	if err != nil {
		return runningUpgradeUnits{}, ErrRecoveryRequired
	}
	node, err := observeUpgradeProcess(ctx, fd, first.node.MainPID, digest, UID)
	if err != nil {
		return runningUpgradeUnits{}, ErrRecoveryRequired
	}
	confirmed, err := confirmRunningUpgrade(ctx, first, digest, health, helper, node, read)
	if err != nil || pinActiveHelper(ctx, &confirmed.helper) != nil {
		return runningUpgradeUnits{}, ErrRecoveryRequired
	}
	return confirmed, nil
}

// Read the unit cgroup itself, not the helper's supervisor subgroup.
func runningUpgradeCgroup() (uint64, uint64, error) {
	root, err := os.Open("/sys/fs/cgroup")
	if err != nil {
		return 0, 0, ErrRecoveryRequired
	}
	defer root.Close()
	if !stoppedUpgradeRoot(root) {
		return 0, 0, ErrRecoveryRequired
	}
	fd, err := interruptedOpen(int(root.Fd()), helperMemoryCgroup[1:], unix.O_DIRECTORY)
	if err != nil {
		return 0, 0, ErrRecoveryRequired
	}
	defer unix.Close(fd)
	var st, parent, named unix.Stat_t
	var fs unix.Statfs_t
	if unix.Fstatfs(fd, &fs) != nil || fs.Type != unix.CGROUP2_SUPER_MAGIC ||
		unix.Fstat(int(root.Fd()), &parent) != nil || parent.Dev == 0 ||
		unix.Fstat(fd, &st) != nil || !stoppedGroupDir(st, uint64(parent.Dev)) || st.Gid != 0 ||
		unix.Lstat("/sys/fs/cgroup"+helperMemoryCgroup, &named) != nil || named.Dev != st.Dev || named.Ino != st.Ino || !stoppedUpgradeRoot(root) {
		return 0, 0, ErrRecoveryRequired
	}
	return uint64(st.Dev), st.Ino, nil
}

// A running unit needs its own live main process and cgroup. The
// forwarding oneshot, when configured, has no main process.
func readRunningUpgradeUnits(ctx context.Context, installed Plan, boot string, show func(context.Context, string) ([]byte, error)) (runningUpgradeUnits, error) {
	if upgradeReviewExpired(ctx) || !bootPattern.MatchString(boot) || show == nil {
		return runningUpgradeUnits{}, ErrRecoveryRequired
	}
	o := runningUpgradeUnits{bootID: boot}
	node, helper, forwarding := expectedStoppedUnits(installed)
	node.ActiveState, node.SubState = "active", "running"
	for _, unit := range []struct {
		name string
		want ServiceState
		dst  *upgradeUnitObservation
	}{
		{nodeUnitName, node, &o.node},
		{helperUnitName, helper, &o.helper},
		{networkUnitName, forwarding, &o.forwarding},
	} {
		if unit.name == networkUnitName && installed.Forwarding == nil {
			continue
		}
		raw, err := show(ctx, unit.name)
		if err != nil || upgradeReviewExpired(ctx) {
			return runningUpgradeUnits{}, ErrRecoveryRequired
		}
		got, err := parseUpgradeUnitState(raw, unit.name, unit.name == nodeUnitName)
		if err != nil {
			return runningUpgradeUnits{}, ErrRecoveryRequired
		}
		if unit.name != networkUnitName {
			if got.MainPID <= 1 || got.control != "/system.slice/"+unit.name {
				return runningUpgradeUnits{}, ErrRecoveryRequired
			}
			unit.want.MainPID = got.MainPID
		}
		if got.ServiceState != unit.want {
			return runningUpgradeUnits{}, ErrRecoveryRequired
		}
		*unit.dst = got
	}
	if o.node.MainPID == o.helper.MainPID {
		return runningUpgradeUnits{}, ErrRecoveryRequired
	}
	return o, nil
}

func confirmRunningUpgrade(ctx context.Context, first runningUpgradeUnits, digest string, health Result, helper, node upgradeHelperProcess, read func() (runningUpgradeUnits, error)) (runningUpgradeUnits, error) {
	if upgradeReviewExpired(ctx) || read == nil || !first.node.validInvocation() || first.cgroupDevice == 0 || first.cgroupInode == 0 ||
		health.Node != first.node.ServiceState || health.Helper != first.helper.ServiceState ||
		!helper.pinned() || !node.pinned() || helper.pid != first.helper.MainPID || node.pid != first.node.MainPID ||
		helper.digest != digest || node.digest != digest || node.executable != helper.executable {
		return runningUpgradeUnits{}, ErrRecoveryRequired
	}
	last, err := read()
	if err != nil || first != last || upgradeReviewExpired(ctx) {
		return runningUpgradeUnits{}, ErrRecoveryRequired
	}
	first.process, first.nodeProcess = helper, node
	return first, nil
}
