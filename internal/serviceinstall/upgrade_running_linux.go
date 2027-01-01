package serviceinstall

import (
	"context"
	"os"
	"strconv"

	"golang.org/x/sys/unix"
)

const activeServiceProperties = upgradeUnitProperties + ",Result,NRestarts,InvocationID,ExecMainStartTimestampMonotonic," + activePolicyProperties

func runningServiceProperties(name string) string {
	if name == helperUnitName {
		return activeServiceProperties + ",OOMPolicy"
	}
	return activeServiceProperties
}

const activePolicyProperties = "Type,NotifyAccess,User,Group,Delegate,Restart,RestartUSec,StartLimitIntervalUSec,StartLimitBurst,KillMode,SuccessExitStatus,RestartPreventExitStatus,RestartForceExitStatus,SendSIGKILL,KillSignal,RestartKillSignal,FinalKillSignal,SendSIGHUP,RemainAfterExit,TimeoutStopUSec"

// A manual start can reset NRestarts. Pin the invocation and start time
// across both samples even if systemd reports zero automatic restarts.
func (u upgradeUnitObservation) validInvocation() bool {
	return upgradeID.MatchString(u.invocation) && u.invocation != "00000000000000000000000000000000" &&
		u.started > 0 && u.started <= u.changed
}

// Recheck the helper after the other units have been read. The final
// sample must match the invocation seen on both sides of the process hash.
func pinActiveHelper(ctx context.Context, helper upgradeUnitObservation) error {
	raw, err := showRunningUpgradeUnit(ctx, helperUnitName)
	if err != nil || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	return checkActiveHelper(helper, raw)
}

func checkActiveHelper(helper upgradeUnitObservation, raw []byte) error {
	sample, err := parseUpgradeUnitState(raw, helperUnitName, true)
	if err != nil || sample != helper || sample.MainPID <= 1 || sample.ActiveState != "active" || sample.SubState != "running" || sample.control != helperMemoryCgroup {
		return ErrRecoveryRequired
	}
	return nil
}

func showRunningUpgradeUnit(ctx context.Context, unit string) ([]byte, error) {
	if unit != nodeUnitName && unit != helperUnitName {
		return showUpgradeUnit(ctx, unit)
	}
	return command(ctx, "/usr/bin/systemctl", "show", unit, "--all", "--no-pager", "--property="+runningServiceProperties(unit))
}

// Preserve both process identities across a generation GET. The caller
// holds DATA and excludes service and namespace changes throughout.
type runningUpgradeUnits struct {
	node, helper, forwarding   upgradeUnitObservation
	process, nodeProcess       upgradeHelperProcess
	bootID                     string
	cgroupDevice, cgroupInode  uint64
	nodeInode, supervisorInode uint64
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
		err = withUpgradeSample(ctx, o.pinRunningGroups)
		if err != nil || upgradeReviewExpired(ctx) {
			return runningUpgradeUnits{}, ErrRecoveryRequired
		}
		return o, nil
	}
	first, err := read()
	if err != nil {
		return runningUpgradeUnits{}, ErrRecoveryRequired
	}
	return withRunningProcesses(ctx, first.node.MainPID, first.helper.MainPID, func() (runningUpgradeUnits, error) {
		health, err := inspectHealthy(ctx, installed, "")
		if err != nil {
			return runningUpgradeUnits{}, ErrRecoveryRequired
		}
		fd := int(releases.Fd())
		helper, node, err := pairedUpgradeReads(ctx,
			func(step context.Context) (upgradeHelperProcess, error) {
				return observeUpgradeHelper(step, fd, first.helper.MainPID, digest)
			},
			func(step context.Context) (upgradeHelperProcess, error) {
				return observeUpgradeProcess(step, fd, first.node.MainPID, digest, UID)
			})
		if err != nil {
			return runningUpgradeUnits{}, ErrRecoveryRequired
		}
		confirmed, err := confirmRunningUpgrade(ctx, first, digest, health, helper, node, read)
		if err != nil || pinActiveHelper(ctx, confirmed.helper) != nil {
			return runningUpgradeUnits{}, ErrRecoveryRequired
		}
		return confirmed, nil
	})
}

// The executable checks each hold their own pidfd only while hashing.
// Keep both identities live through the last blocking systemd query, even
// if the node exits while the helper is being checked.
func withRunningProcesses(ctx context.Context, node, helper int, observe func() (runningUpgradeUnits, error)) (runningUpgradeUnits, error) {
	if upgradeReviewExpired(ctx) || observe == nil || node <= 1 || helper <= 1 || node == helper || node > 1<<31-1 || helper > 1<<31-1 {
		return runningUpgradeUnits{}, ErrRecoveryRequired
	}
	var pair [2]unix.PollFd
	for i, pid := range []int{node, helper} {
		fd, err := unix.PidfdOpen(pid, 0)
		if err != nil {
			return runningUpgradeUnits{}, ErrRecoveryRequired
		}
		defer unix.Close(fd)
		pair[i] = unix.PollFd{Fd: int32(fd), Events: unix.POLLIN}
	}
	confirmed, err := observe()
	n, pollErr := unix.Poll(pair[:], 0)
	if err != nil || pollErr != nil || n != 0 || upgradeReviewExpired(ctx) {
		return runningUpgradeUnits{}, ErrRecoveryRequired
	}
	return confirmed, nil
}

// A process's own membership does not establish that it is alone. Pin
// both leaves even when the optional memory envelope is absent. The
// helper unit itself remains the generation identity.
func (o *runningUpgradeUnits) pinRunningGroups() error {
	root, err := os.Open("/sys/fs/cgroup")
	if err != nil {
		return ErrRecoveryRequired
	}
	defer root.Close()
	if !stoppedUpgradeRoot(root) || o.readRunningGroups(int(root.Fd())) != nil || !stoppedUpgradeRoot(root) {
		return ErrRecoveryRequired
	}
	return nil
}

func (o *runningUpgradeUnits) readRunningGroups(root int) error {
	var st unix.Stat_t
	if unix.Fstat(root, &st) != nil || st.Dev == 0 || !upgradeGroupDir(st, uint64(st.Dev), false) ||
		o.node.MainPID <= 1 || o.helper.MainPID <= 1 || o.node.MainPID == o.helper.MainPID {
		return ErrRecoveryRequired
	}
	device := uint64(st.Dev)
	// Open each child relative to its retained parent. Recheck all names
	// at the end so a replaced ancestor cannot hide a detached leaf.
	const slice, helper, supervisor, node = 0, 1, 2, 3
	groups := [...]struct {
		name   string
		parent int
		pid    int
		fd     int
		ino    uint64
		gid    uint32
	}{
		slice:      {name: "system.slice", parent: -1},
		helper:     {name: helperUnitName, parent: slice},
		supervisor: {name: "supervisor", parent: helper, pid: o.helper.MainPID},
		node:       {name: nodeUnitName, parent: slice, pid: o.node.MainPID},
	}
	parentFD := func(i int) int {
		if i == slice {
			return root
		}
		return groups[groups[i].parent].fd
	}
	for i := range groups {
		g := &groups[i]
		fd, err := interruptedOpen(parentFD(i), g.name, unix.O_DIRECTORY)
		if err != nil {
			return ErrRecoveryRequired
		}
		defer unix.Close(fd)
		if unix.Fstat(fd, &st) != nil || !upgradeGroupDir(st, device, i == helper || i == supervisor) {
			return ErrRecoveryRequired
		}
		var controlGID uint32
		if i == supervisor {
			if st.Gid != groups[helper].gid {
				return ErrRecoveryRequired
			}
			controlGID = st.Gid
		}
		if !stoppedGroupValue(fd, "cgroup.type", "domain\n") ||
			!upgradeGroupValue(fd, "cgroup.freeze", "0\n", controlGID) ||
			!upgradeGroupValue(fd, "cgroup.events", "populated 1\nfrozen 0\n", controlGID) {
			return ErrRecoveryRequired
		}
		g.fd, g.ino, g.gid = fd, st.Ino, st.Gid
		if i == slice {
			continue // system.slice includes unrelated services
		}
		want := ""
		if g.pid > 0 {
			want = strconv.Itoa(g.pid) + "\n"
		}
		if !stoppedGroupValue(fd, "cgroup.procs", want) || !stoppedGroupChildren(fd, i == helper) {
			return ErrRecoveryRequired
		}
	}
	for i := len(groups) - 1; i >= 0; i-- {
		g := groups[i]
		named, err := interruptedOpen(parentFD(i), g.name, unix.O_DIRECTORY)
		if err != nil {
			return ErrRecoveryRequired
		}
		err = unix.Fstat(named, &st)
		if unix.Close(named) != nil || err != nil || !stoppedGroupDir(st, device) || st.Ino != g.ino || st.Gid != g.gid {
			return ErrRecoveryRequired
		}
	}
	o.cgroupDevice, o.cgroupInode = device, groups[helper].ino
	o.supervisorInode, o.nodeInode = groups[supervisor].ino, groups[node].ino
	return nil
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
		unix.Fstat(fd, &st) != nil || !upgradeGroupDir(st, uint64(parent.Dev), true) ||
		unix.Lstat("/sys/fs/cgroup"+helperMemoryCgroup, &named) != nil || named.Dev != st.Dev || named.Ino != st.Ino ||
		named.Uid != st.Uid || named.Gid != st.Gid || named.Mode != st.Mode || !stoppedUpgradeRoot(root) {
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
		got, err := parseUpgradeUnitState(raw, unit.name, unit.name != networkUnitName)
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
	if upgradeReviewExpired(ctx) || read == nil || !first.node.validInvocation() || !first.helper.validInvocation() || first.cgroupDevice == 0 || first.cgroupInode == 0 || first.nodeInode == 0 || first.supervisorInode == 0 ||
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
