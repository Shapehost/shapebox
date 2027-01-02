//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01interrupt && ins01reboot && !ins01rollback && !ins01fleet && !ins01crash

package serviceinstall

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/shapehost/shapebox/internal/fsidentity"
	"golang.org/x/sys/unix"
)

const ins01RebootUnusedProperties = ",ExecMainExitTimestampMonotonic,ActiveEnterTimestampMonotonic,ActiveExitTimestampMonotonic,ExecMainCode,ExecMainStatus"

// These are observations of the new boot, not replacements for the old
// stopped-unit evidence. The caller must retain fresh unit references and
// exclude service changes before and throughout recovery.
type ins01RebootStopped struct {
	root         *os.File
	installation string
	boot         string
	device       uint64
	totalMemory  uint64
	node, helper upgradeUnitObservation
	groups       [5]uint64
}

// A freshly loaded, unused unit can have no state-change time until
// systemd coldplugs it during daemon-reload. Only permit an unset stamp
// to be initialized inside that exact call. Both samples have already
// proved zero start, exit and restart history and no invocation or job.
// All other fields, including the boot and cgroup identities, must match.
func (s ins01RebootStopped) matchesReload(after ins01RebootStopped, start, end uint64) bool {
	if start == 0 || end < start || s.node.changed > start || s.helper.changed > start {
		return false
	}
	initialize := func(old *upgradeUnitObservation, current upgradeUnitObservation) {
		if old.changed == 0 && current.changed >= start && current.changed <= end {
			old.changed = current.changed
		}
	}
	initialize(&s.node, after.node)
	initialize(&s.helper, after.helper)
	return s == after
}

func showINS01RebootUnusedUnit(ctx context.Context, name string) ([]byte, error) {
	if name != nodeUnitName && name != helperUnitName {
		return nil, ErrRecoveryRequired
	}
	return command(ctx, "/usr/bin/systemctl", "show", name, "--all", "--no-pager", "--property="+runningServiceProperties(name)+ins01RebootUnusedProperties)
}

// An unused unit may have a zero state-change time. Require the actual
// start/exit/invocation fields to be empty instead of fabricating a stop.
// Keep the full effective service policy and canonical property checks.
func parseINS01RebootUnusedUnit(raw []byte, name string, installed Plan) (upgradeUnitObservation, error) {
	var zero upgradeUnitObservation
	if name != nodeUnitName && name != helperUnitName || installed.Forwarding != nil || len(raw) == 0 || len(raw) > 4096 || raw[len(raw)-1] != '\n' {
		return zero, ErrRecoveryRequired
	}
	properties := runningServiceProperties(name) + ins01RebootUnusedProperties
	values := make(map[string]string)
	for line := range strings.SplitSeq(string(raw[:len(raw)-1]), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if _, present := values[key]; !ok || present {
			return zero, ErrRecoveryRequired
		}
		values[key] = value
	}
	if len(values) != strings.Count(properties, ",")+1 {
		return zero, ErrRecoveryRequired
	}
	for key := range strings.SplitSeq(properties, ",") {
		if _, ok := values[key]; !ok {
			return zero, ErrRecoveryRequired
		}
	}
	for _, key := range []string{"MainPID", "ControlPID", "NRestarts", "ExecMainStartTimestampMonotonic", "ExecMainExitTimestampMonotonic", "ActiveEnterTimestampMonotonic", "ActiveExitTimestampMonotonic", "ExecMainCode", "ExecMainStatus"} {
		if values[key] != "0" {
			return zero, ErrRecoveryRequired
		}
	}
	for _, key := range []string{"DropInPaths", "Job", "TriggeredBy", "ControlGroup", "InvocationID"} {
		if values[key] != "" {
			return zero, ErrRecoveryRequired
		}
	}
	changed, err := strconv.ParseUint(values["StateChangeTimestampMonotonic"], 10, 64)
	if err != nil || changed == ^uint64(0) || strconv.FormatUint(changed, 10) != values["StateChangeTimestampMonotonic"] ||
		values["Id"] != name || values["Result"] != "success" || !activeUnitPolicy(name, values) {
		return zero, ErrRecoveryRequired
	}
	node, helper, _ := expectedStoppedUnits(installed)
	want := node
	if name == helperUnitName {
		want = helper
		want.ActiveState, want.SubState = "inactive", "dead"
	}
	u := upgradeUnitObservation{ServiceState: ServiceState{LoadState: values["LoadState"], ActiveState: values["ActiveState"], SubState: values["SubState"], FragmentPath: values["FragmentPath"], UnitFileState: values["UnitFileState"]}, changed: changed}
	if u.ServiceState != want {
		return zero, ErrRecoveryRequired
	}
	return u, nil
}

func observeINS01RebootStopped(ctx context.Context, installed Plan, bootID string, cgroups *os.File) (ins01RebootStopped, error) {
	var zero ins01RebootStopped
	if upgradeReviewExpired(ctx) || !bootPattern.MatchString(bootID) || installed.Forwarding != nil || installed.Config.ResourceEnvelope ||
		installed.Config.Installer.EnableService || !stoppedUpgradeRoot(cgroups) || checkDisabledUpgrade(ctx) != nil {
		return zero, ErrRecoveryRequired
	}
	var root unix.Stat_t
	if unix.Fstat(int(cgroups.Fd()), &root) != nil || root.Dev == 0 {
		return zero, ErrRecoveryRequired
	}
	read := func() (ins01RebootStopped, error) {
		boot, err := smallText("/proc/sys/kernel/random/boot_id")
		if err != nil || boot != bootID || upgradeReviewExpired(ctx) || !stoppedUpgradeRoot(cgroups) {
			return zero, ErrRecoveryRequired
		}
		out := ins01RebootStopped{root: cgroups, installation: installed.Digest, boot: boot, device: uint64(root.Dev)}
		memory, memoryErr := boundedMemoryRead("/proc/meminfo")
		total, totalErr := memoryTotal(memory)
		if memoryErr != nil || totalErr != nil || validateMemoryBudget(installed, total) != nil {
			return zero, ErrRecoveryRequired
		}
		out.totalMemory = total
		for _, unit := range []struct {
			name string
			dst  *upgradeUnitObservation
		}{{nodeUnitName, &out.node}, {helperUnitName, &out.helper}} {
			raw, err := showINS01RebootUnusedUnit(ctx, unit.name)
			if err != nil {
				return zero, ErrRecoveryRequired
			}
			*unit.dst, err = parseINS01RebootUnusedUnit(raw, unit.name, installed)
			if err != nil {
				return zero, ErrRecoveryRequired
			}
		}
		out.groups, err = rollbackGroups(cgroups, out.device, rollbackUnits{bootID: boot, nodeChanged: out.node.changed, helperChanged: out.helper.changed}, false)
		now, clockErr := nodeHealthUsec()
		if err != nil || clockErr != nil || now == 0 || out.node.changed > now || out.helper.changed > now ||
			out.groups[0] != root.Ino || out.groups[1] == 0 || out.groups[2] != 0 || out.groups[3] != 0 || out.groups[4] != 0 || upgradeReviewExpired(ctx) {
			return zero, ErrRecoveryRequired
		}
		return out, nil
	}
	first, err := read()
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	second, err := read()
	if err != nil || first != second {
		return zero, ErrRecoveryRequired
	}
	return first, nil
}

type ins01RebootHelperSample struct {
	node, helper               upgradeUnitObservation
	process                    upgradeHelperProcess
	boot                       string
	device, inode, totalMemory uint64
	dataMount                  ins01RebootDataMount
}

type ins01RebootDataMount struct {
	id, namespaceDevice, namespaceInode uint64
}

func (m ins01RebootDataMount) valid() bool {
	return m.id != 0 && m.namespaceDevice != 0 && m.namespaceInode != 0
}

// Read the mount in the helper's namespace rather than the observer's. The
// proc root is a kernel link selected only by an already pinned process; DATA
// below it is opened without following links and must be the original XFS
// object. A pidfd plus repeated credentials, executable and namespace checks
// refuse a sample when an exit or a changed identity is observed. The caller
// retains service and namespace exclusion throughout both observations.
func observeINS01RebootDataMount(ctx context.Context, p upgradeHelperProcess, installed Plan, boot string) (ins01RebootDataMount, error) {
	var zero ins01RebootDataMount
	path, original := installed.Config.Installer.DataDir, installed.Snapshot
	if upgradeReviewExpired(ctx) || !p.pinned() || p.digest != installed.Agent.SHA256 || !bootPattern.MatchString(boot) ||
		!filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" || original.DataDir != path ||
		original.DataDevice == 0 || original.DataInode == 0 || !fsidentity.ValidUUID(original.FilesystemUUID) {
		return zero, ErrRecoveryRequired
	}
	pidfd, err := unix.PidfdOpen(p.pid, 0)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	defer unix.Close(pidfd)
	proc := "/proc/" + strconv.Itoa(p.pid)
	var fs unix.Statfs_t
	if unix.Statfs(proc, &fs) != nil || fs.Type != unix.PROC_SUPER_MAGIC {
		return zero, ErrRecoveryRequired
	}
	current := func() bool {
		stat, e1 := boundedMemoryRead(proc + "/stat")
		status, e2 := boundedMemoryRead(proc + "/status")
		start, e3 := upgradeHelperStart(p.pid, stat, status)
		var executable unix.Stat_t
		n, pollErr := unix.Poll([]unix.PollFd{{Fd: int32(pidfd), Events: unix.POLLIN}}, 0)
		return e1 == nil && e2 == nil && e3 == nil && start == p.start && unix.Stat(proc+"/exe", &executable) == nil &&
			interruptedStamp(executable) == p.executable && pollErr == nil && n == 0 && !upgradeReviewExpired(ctx)
	}
	read := func() (ins01RebootDataMount, error) {
		var namespace unix.Stat_t
		if !current() || unix.Stat(proc+"/ns/mnt", &namespace) != nil {
			return zero, ErrRecoveryRequired
		}
		root, err := os.Open(proc + "/root")
		if err != nil {
			return zero, ErrRecoveryRequired
		}
		defer root.Close()
		data, err := openDrainAt(root, path[1:], unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NONBLOCK)
		if err != nil {
			return zero, ErrRecoveryRequired
		}
		defer data.Close()
		var st, after unix.Stat_t
		var mount unix.Statx_t
		identity, err := fsidentity.ObserveFD(int(data.Fd()), original.DataDevice)
		if err != nil || identity.BootID != boot || identity.FilesystemUUID != original.FilesystemUUID ||
			unix.Fstat(int(data.Fd()), &st) != nil || st.Ino != original.DataInode || st.Mode != unix.S_IFDIR|0700 || st.Uid != 0 || st.Gid != 0 ||
			unix.Statx(int(data.Fd()), "", unix.AT_EMPTY_PATH, unix.STATX_MNT_ID, &mount) != nil || mount.Mask&unix.STATX_MNT_ID == 0 ||
			unix.Stat(proc+"/ns/mnt", &after) != nil || after.Dev != namespace.Dev || after.Ino != namespace.Ino || !current() {
			return zero, ErrRecoveryRequired
		}
		out := ins01RebootDataMount{mount.Mnt_id, uint64(namespace.Dev), namespace.Ino}
		if !out.valid() {
			return zero, ErrRecoveryRequired
		}
		return out, nil
	}
	first, err := read()
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	second, err := read()
	if err != nil || first != second || !current() {
		return zero, ErrRecoveryRequired
	}
	return first, nil
}

// Retain the original root and system.slice identities while proving the
// never-started node has no cgroup. The running helper is checked separately.
func (s ins01RebootStopped) nodeAbsent() bool {
	if s.root == nil || !stoppedUpgradeRoot(s.root) || s.device == 0 || s.groups[0] == 0 || s.groups[1] == 0 {
		return false
	}
	var st unix.Stat_t
	if unix.Fstat(int(s.root.Fd()), &st) != nil || uint64(st.Dev) != s.device || st.Ino != s.groups[0] {
		return false
	}
	fd, err := interruptedOpen(int(s.root.Fd()), "system.slice", unix.O_DIRECTORY)
	if err != nil {
		return false
	}
	defer unix.Close(fd)
	if unix.Fstat(fd, &st) != nil || !stoppedGroupDir(st, s.device) || st.Ino != s.groups[1] || st.Gid != 0 ||
		unix.Fstatat(fd, nodeUnitName, &st, unix.AT_SYMLINK_NOFOLLOW) != unix.ENOENT {
		return false
	}
	return unix.Fstatat(int(s.root.Fd()), "system.slice", &st, unix.AT_SYMLINK_NOFOLLOW) == nil &&
		stoppedGroupDir(st, s.device) && st.Ino == s.groups[1] && st.Gid == 0 && stoppedUpgradeRoot(s.root)
}

func observeINS01RebootHelper(ctx context.Context, installed Plan, stopped ins01RebootStopped) (ins01RebootHelperSample, error) {
	var zero ins01RebootHelperSample
	if upgradeReviewExpired(ctx) || installed.Digest != stopped.installation || installed.Forwarding != nil || !stopped.nodeAbsent() {
		return zero, ErrRecoveryRequired
	}
	read := func() (ins01RebootHelperSample, error) {
		boot, err := smallText("/proc/sys/kernel/random/boot_id")
		if err != nil || boot != stopped.boot || upgradeReviewExpired(ctx) || !stopped.nodeAbsent() {
			return zero, ErrRecoveryRequired
		}
		raw, err := showINS01RebootUnusedUnit(ctx, nodeUnitName)
		if err != nil {
			return zero, ErrRecoveryRequired
		}
		node, err := parseINS01RebootUnusedUnit(raw, nodeUnitName, installed)
		if err != nil || node != stopped.node {
			return zero, ErrRecoveryRequired
		}
		raw, err = showRunningUpgradeUnit(ctx, helperUnitName)
		if err != nil {
			return zero, ErrRecoveryRequired
		}
		helper, err := parseUpgradeUnitState(raw, helperUnitName, true)
		_, want, _ := expectedStoppedUnits(installed)
		want.MainPID = helper.MainPID
		if err != nil || helper.ServiceState != want || helper.MainPID <= 1 || helper.control != helperMemoryCgroup {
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
		proc, err := observeUpgradeHelper(ctx, int(releases.Fd()), helper.MainPID, installed.Agent.SHA256)
		if err != nil || !rollbackRootMatches(releases, path) || !proc.pinned() || proc.pid != helper.MainPID || verifyHelperMemory(ctx, installed, proc.pid) != nil {
			return zero, ErrRecoveryRequired
		}
		mount, err := observeINS01RebootDataMount(ctx, proc, installed, boot)
		if err != nil {
			return zero, ErrRecoveryRequired
		}
		membership, err := boundedMemoryRead("/proc/" + strconv.Itoa(proc.pid) + "/cgroup")
		if err != nil || string(membership) != "0::"+helperMemoryCgroup+"/supervisor\n" {
			return zero, ErrRecoveryRequired
		}
		mem, err := boundedMemoryRead("/proc/meminfo")
		if err != nil {
			return zero, ErrRecoveryRequired
		}
		total, err := memoryTotal(mem)
		dev, ino, groupErr := runningUpgradeCgroup()
		if err != nil || groupErr != nil || dev != stopped.device || ino == 0 || !stopped.nodeAbsent() || upgradeReviewExpired(ctx) {
			return zero, ErrRecoveryRequired
		}
		return ins01RebootHelperSample{node: node, helper: helper, process: proc, boot: boot, device: dev, inode: ino, totalMemory: total, dataMount: mount}, nil
	}
	first, err := read()
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	second, err := read()
	if err != nil || first != second {
		return zero, ErrRecoveryRequired
	}
	return first, nil
}
