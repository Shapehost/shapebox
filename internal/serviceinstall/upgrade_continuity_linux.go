package serviceinstall

import (
	"context"
	"io"
	"maps"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/localhelper"
	"golang.org/x/sys/unix"
)

// Private diagnostic for class (ii) resource-envelope installations only.
// The trusted observer must pin the helper process and executable, check
// its hash against the installed file, and sample procfs and systemd.
// No stopped observation can be used as a running generation.
type upgradeHelperProcess struct {
	pid    int
	start  uint64
	digest string
	// PID and start ticks survive exec, including into an identical copy.
	executable upgradeJournalStamp
}

func (p upgradeHelperProcess) pinned() bool {
	return p.pid > 1 && p.pid <= 1<<31-1 && p.start > 0 && p.executable.Ino != 0 && p.executable.Size > 0 && p.executable.Size <= 512<<20
}

type stoppedUpgradeUnits struct {
	node, helper, forwarding    upgradeUnitObservation
	process                     upgradeHelperProcess
	bootID, meminfo, nodeMemory string
}

func (o stoppedUpgradeUnits) validServices(installed Plan, helperPID int) bool {
	node, helper, forwarding := expectedStoppedUnits(installed)
	helper.MainPID = helperPID
	return helperPID > 1 && o.helper.control == helperMemoryCgroup &&
		o.node.changed != 0 && o.helper.changed != 0 &&
		o.node.ServiceState == node && o.helper.ServiceState == helper &&
		o.forwarding.ServiceState == forwarding && (installed.Forwarding == nil) == (o.forwarding.changed == 0)
}

// The node-UID observer must use ProbeProcess on the installed socket
// with the PID supplied by the first validated process observation.
type upgradeNodeProbe func(context.Context, int) (localhelper.ProbeResponse, error)

// While the node is stopped, each helper invocation must retain the same
// hierarchy between writer checks. Zero denotes an unsampled hierarchy.
// The root and helper always have nonzero inodes on a successful scan.
type stoppedResourceIdentity struct {
	groups     [7]uint64
	forwarding uint64
}

type upgradeResourceReview struct {
	failedTarget bool
	identity     *stoppedResourceIdentity
	probe        upgradeNodeProbe
	original     upgradeHelperProcess
	observe      func(context.Context) (stoppedUpgradeUnits, error)
	clock        func() time.Time
	restored     *restoredResourcePin
	target       *targetResourcePin
}

// The active writer supplies the original, authenticated rollback tail
// under the DATA lock and independently checks the live files, journal and
// marker absence around every callback. Keep this separate from interruption
// diagnostics, where helper_started always refers to the target.
type restoredResourcePin struct {
	first    stoppedUpgradeUnits
	dev, ino uint64
}

func restoredResourceContinuity(root *os.File, prior upgradeReplayHistory, tail upgradeInterruptedTail, original upgradeHelperProcess, identity *stoppedResourceIdentity) func(context.Context, stoppedUpgradeUnits, uint64, uint64) error {
	var records map[string]string
	if len(tail.Records) == 8 || len(tail.Records) == 10 {
		records = maps.Clone(tail.Records)
	}
	return func(ctx context.Context, first stoppedUpgradeUnits, dev, ino uint64) error {
		if identity == nil || records == nil || !maps.Equal(records, tail.Records) {
			return ErrRecoveryRequired
		}
		installed := tail.Proof.Installed
		r := upgradeResourceReview{
			identity: identity, original: original, clock: time.Now, probe: installedWorkspaceProbe(installed),
			restored: &restoredResourcePin{first, dev, ino},
			observe: func(step context.Context) (stoppedUpgradeUnits, error) {
				return observeStoppedUpgrade(step, tail.Proof.Generation.HelperSHA256, installed)
			},
		}
		return r.review(ctx, root, prior, tail)
	}
}

type targetResourcePin struct {
	first      stoppedUpgradeUnits
	dev, ino   uint64
	executable upgradeJournalStamp
}

// Construct a fresh check for each locked scan. The writer may advance
// from helper_started to helper_verified between calls, never during the
// two observations of a single invocation.
func targetResourceContinuity(root *os.File, prior upgradeReplayHistory, tail upgradeInterruptedTail, original upgradeHelperProcess, target upgradeJournalStamp, identity *stoppedResourceIdentity) func(context.Context, stoppedUpgradeUnits, uint64, uint64) error {
	return checkTargetResources(root, prior, tail, original, target, identity, false)
}

func checkTargetResources(root *os.File, prior upgradeReplayHistory, tail upgradeInterruptedTail, original upgradeHelperProcess, target upgradeJournalStamp, identity *stoppedResourceIdentity, failed bool) func(context.Context, stoppedUpgradeUnits, uint64, uint64) error {
	var records map[string]string
	if len(tail.Records) == 9 || len(tail.Records) == 10 {
		records = maps.Clone(tail.Records)
	}
	return func(ctx context.Context, first stoppedUpgradeUnits, dev, ino uint64) error {
		if identity == nil || records == nil || !maps.Equal(records, tail.Records) {
			return ErrRecoveryRequired
		}
		installed, ok := upgradedPlan(tail.Proof.Installed, tail.Proof.Manifest)
		if !ok || installed.Agent.SHA256 != first.process.digest {
			return ErrRecoveryRequired
		}
		r := upgradeResourceReview{
			identity: identity, original: original, clock: time.Now, probe: installedWorkspaceProbe(installed),
			target: &targetResourcePin{first, dev, ino, target}, failedTarget: failed,
			observe: func(step context.Context) (stoppedUpgradeUnits, error) {
				return observeStoppedUpgrade(step, installed.Agent.SHA256, installed)
			},
		}
		return r.review(ctx, root, prior, tail)
	}
}

// Only the two rollback branches taken by the active writer can reach
// Stage 1. The historical rollback reader also recognizes other prefixes.
func (r upgradeResourceReview) checkPrefix(prior upgradeReplayHistory, tail upgradeInterruptedTail) error {
	if r.failedTarget {
		// The running target must already have been measured by this writer.
		// Rollback intent never establishes a new resource baseline.
		if r.target == nil || r.restored != nil || r.identity == nil || r.identity.groups[0] == 0 || r.identity.groups[2] != r.target.ino || r.target.ino == 0 || tail.Records["helper_started.json"] == "" {
			return ErrRecoveryRequired
		}
		if len(tail.Records) == 10 {
			return checkUpgradeRollbackIntent(prior, tail)
		}
		if len(tail.Records) != 9 {
			return ErrRecoveryRequired
		}
	}
	if r.restored != nil {
		n := len(tail.Records) - 2 // Exclude the plan and rollback intent.
		if r.target != nil || n != 6 && n != 8 {
			return ErrRecoveryRequired
		}
		return checkUpgradeRollbackIntent(prior, tail)
	}
	disposition, err := classifyUpgradeInterruption(prior, tail)
	if err != nil {
		return ErrRecoveryRequired
	}
	if r.target != nil {
		if disposition != upgradeInspectBackups || len(tail.Records) != 9 && len(tail.Records) != 10 {
			return ErrRecoveryRequired
		}
		return nil
	}
	if _, started := tail.Records["helper_started.json"]; started {
		if disposition != upgradeInspectBackups || len(tail.Records) != 9 {
			return ErrRecoveryRequired
		}
	} else if disposition != upgradeInspectAdmission || len(tail.Records) != 4 {
		return ErrRecoveryRequired
	}
	return nil
}

// The operator must independently protect and pin the unified hierarchy,
// the intent-time observation and the complete journal under the DATA lock.
func (r upgradeResourceReview) review(ctx context.Context, root *os.File, prior upgradeReplayHistory, tail upgradeInterruptedTail) error {
	// Stage the sample until the original cgroup root is verified again.
	identity := r.identity
	if identity != nil {
		pending := *identity
		r.identity = &pending
	}
	if !stoppedUpgradeRoot(root) || r.compare(ctx, root, prior, tail) != nil || !stoppedUpgradeRoot(root) {
		return ErrRecoveryRequired
	}
	if identity != nil {
		if upgradeReviewExpired(ctx) {
			return ErrRecoveryRequired
		}
		*identity = *r.identity
	}
	return nil
}

func stoppedUpgradeRoot(root *os.File) bool {
	defer runtime.KeepAlive(root)
	var fs unix.Statfs_t
	var named, opened unix.Stat_t
	const path = "/sys/fs/cgroup"
	if root == nil || rootPath(path, true) != nil || unix.Lstat(path, &named) != nil ||
		unix.Fstat(int(root.Fd()), &opened) != nil || opened.Dev != named.Dev || opened.Ino != named.Ino ||
		opened.Gid != 0 || named.Gid != 0 ||
		unix.Fstatfs(int(root.Fd()), &fs) != nil || fs.Type != unix.CGROUP2_SUPER_MAGIC {
		return false
	}
	return true
}

func (r upgradeResourceReview) compare(ctx context.Context, root *os.File, prior upgradeReplayHistory, tail upgradeInterruptedTail) error {
	if upgradeReviewExpired(ctx) || root == nil || r.observe == nil || r.probe == nil || r.clock == nil || !r.original.pinned() {
		return ErrRecoveryRequired
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	// The historical classifier checks the entire prefix and the exact
	// grant at intent. Do not select the phase from observer input.
	var plan upgradeJournalPlan
	g := tail.Proof.Generation
	env := g.ResourceEnvelope
	if r.checkPrefix(prior, tail) != nil || !canonicalUpgradeRecord(tail.Records["plan.json"], &plan) ||
		env == nil || len(env.Cgroups) != 7 || r.original.digest != g.HelperSHA256 {
		return ErrRecoveryRequired
	}
	groups := [7]hostruntime.ResourceCgroup(env.Cgroups)
	hostTotal := env.HostTotalBytes
	records := maps.Clone(tail.Records)
	_, started := records["helper_started.json"]
	if pin := r.restored; pin != nil {
		p := pin.first.process
		if pin.dev != g.CgroupDevice || !pin.first.helper.validInvocation() ||
			p.start <= r.original.start || p.digest != r.original.digest || p.executable != r.original.executable {
			return ErrRecoveryRequired
		}
		if _, err := expectedUpgradeGeneration(plan, tail.Proof, true, pin.ino); err != nil {
			return ErrRecoveryRequired
		}
	}
	if pin := r.target; pin != nil {
		p := pin.first.process
		if pin.dev != g.CgroupDevice || !pin.first.helper.validInvocation() ||
			p.start <= r.original.start || p.digest != plan.Binding.TargetAgentSHA256 ||
			p.executable != pin.executable || pin.executable.Size != plan.Binding.TargetAgentSize {
			return ErrRecoveryRequired
		}
		if _, err := expectedUpgradeGeneration(plan, tail.Proof, false, pin.ino); err != nil {
			return ErrRecoveryRequired
		}
	}
	if limit, ok := helperMemoryLimit(tail.Proof.Installed); ok && groups[2].MemoryMax != strconv.FormatUint(limit, 10) {
		return ErrRecoveryRequired
	}
	grant := plan.Authorization.Payload.ExpiresAt
	timer := upgradeReviewClock{clock: r.clock}
	if timer.sample().Before(tail.Proof.IntentTime) || timer.check(ctx, grant, tail.Proof.CertificateExpires) != nil {
		return ErrRecoveryRequired
	}
	window := timer
	var first stoppedUpgradeUnits
	var expected stoppedResourceIdentity
	if r.identity != nil {
		expected = *r.identity
	}
	for pass := range 2 {
		o, err := r.observe(ctx)
		if err != nil || upgradeReviewExpired(ctx) || o.bootID != g.BootID || !o.process.pinned() || len(o.meminfo) > 65536 || len(o.nodeMemory) > 4096 {
			return ErrRecoveryRequired
		}
		if pin := r.restored; pin != nil {
			// Each sample must match the restored source, even if
			// the failed candidate left a helper_started record.
			if !o.sameStoppedStart(pin.first, hostTotal) {
				return ErrRecoveryRequired
			}
		} else if pin := r.target; pin != nil {
			if !o.sameStoppedStart(pin.first, hostTotal) {
				return ErrRecoveryRequired
			}
		} else if started {
			// systemd may retain or recreate the helper cgroup. The
			// process, however, must be newer and use the exact target.
			if o.process.start <= r.original.start || o.process.digest != plan.Binding.TargetAgentSHA256 {
				return ErrRecoveryRequired
			}
		} else if o.process != r.original {
			return ErrRecoveryRequired
		}
		total, err := memoryTotal([]byte(o.meminfo))
		o.meminfo = "" // Other /proc/meminfo counters change between reads.
		if err != nil || total != hostTotal || (pass == 1 && o != first) {
			return ErrRecoveryRequired
		}
		first = o
		if !o.validServices(tail.Proof.Installed, o.process.pid) {
			return ErrRecoveryRequired
		}
		properties, err := memoryProperties([]byte(o.nodeMemory))
		if err != nil || properties["MainPID"] != "0" || properties["ControlGroup"] != o.node.control || properties["MemoryMax"] != groups[6].MemoryMax || properties["MemorySwapMax"] != "0" {
			return ErrRecoveryRequired
		}
		current, err := readStoppedUpgradeGroups(root, groups, g.CgroupDevice, o.process.pid, properties["ControlGroup"])
		if err != nil {
			return ErrRecoveryRequired
		}
		if pin := r.restored; pin != nil {
			if current[2] != pin.ino {
				return ErrRecoveryRequired
			}
		} else if pin := r.target; pin != nil {
			if current[2] != pin.ino {
				return ErrRecoveryRequired
			}
		} else if !started && current[2] != g.CgroupInode {
			return ErrRecoveryRequired
		}
		forwarding, err := readForwardingGroup(root, g.CgroupDevice, current[1], tail.Proof.Installed.Forwarding != nil, o.forwarding.control)
		observed := stoppedResourceIdentity{groups: current, forwarding: forwarding}
		if err != nil || upgradeReviewExpired(ctx) || expected != (stoppedResourceIdentity{}) && observed != expected {
			return ErrRecoveryRequired
		}
		expected = observed
		if pass == 0 {
			// Keep the original monotonic deadline across both observations.
			// The separate wall samples bound the helper's timestamp.
			before := window.sample()
			if before.IsZero() || timer.check(ctx, grant, tail.Proof.CertificateExpires) != nil || window.check(ctx, grant, tail.Proof.CertificateExpires) != nil {
				return ErrRecoveryRequired
			}
			reply, err := r.probe(ctx, o.process.pid)
			after := window.sample()
			if err != nil || after.IsZero() || timer.check(ctx, grant, tail.Proof.CertificateExpires) != nil ||
				window.check(ctx, grant, tail.Proof.CertificateExpires) != nil ||
				!validStoppedProbe(reply, before, after, o.bootID, tail.Proof.Installed.Config.Installer.DataDir) {
				return ErrRecoveryRequired
			}
		}
	}
	// Include elapsed time through both scans and reject a wall-clock
	// jump or journal change during observation.
	if timer.check(ctx, grant, tail.Proof.CertificateExpires) != nil || window.sample().IsZero() {
		return ErrRecoveryRequired
	}
	if !maps.Equal(records, tail.Records) || r.checkPrefix(prior, tail) != nil || window.check(ctx, grant, tail.Proof.CertificateExpires) != nil || timer.check(ctx, grant, tail.Proof.CertificateExpires) != nil {
		return ErrRecoveryRequired
	}
	if r.identity != nil {
		*r.identity = expected
	}
	return nil
}

func readStoppedUpgradeGroups(root *os.File, groups [7]hostruntime.ResourceCgroup, device uint64, pid int, control string) ([7]uint64, error) {
	return readUpgradeGroups(root, groups, device, pid, control, false)
}

// readUpgradeGroups reads through the pinned hierarchy. ENOENT on the
// node directory itself is distinct from a missing controller file.
func readUpgradeGroups(root *os.File, groups [7]hostruntime.ResourceCgroup, device uint64, pid int, control string, frozenHelper bool) ([7]uint64, error) {
	return readUpgradeGroupMembers(root, groups, device, pid, control, frozenHelper, 0)
}

// A running node is permitted only while its controlled start is held.
// Persistent and smoke groups must still be empty until release.
func readUpgradeGroupMembers(root *os.File, groups [7]hostruntime.ResourceCgroup, device uint64, pid int, control string, frozenHelper bool, nodePID int) ([7]uint64, error) {
	if nodePID != 0 && (nodePID <= 1 || nodePID == pid || control != nodeMemoryCgroup || frozenHelper) {
		return [7]uint64{}, ErrRecoveryRequired
	}
	defer runtime.KeepAlive(root)
	var ids [7]uint64
	var st unix.Stat_t
	for i, group := range groups {
		path := strings.TrimPrefix(group.Path, "/")
		if path == "" {
			path = "."
		}
		fd, err := interruptedOpen(int(root.Fd()), path, unix.O_DIRECTORY)
		if group.Path == nodeMemoryCgroup && control == "" && err == unix.ENOENT {
			// Require the independently verified parent to still exist.
			if unix.Fstatat(int(root.Fd()), "system.slice", &st, unix.AT_SYMLINK_NOFOLLOW) != nil || st.Ino != ids[1] || !upgradeGroupDir(st, device, false) {
				return ids, ErrRecoveryRequired
			}
			continue
		}
		if err != nil {
			return ids, ErrRecoveryRequired
		}
		defer unix.Close(fd)
		child := helperUpgradeChild(group.Path)
		if unix.Fstat(fd, &st) != nil || !upgradeGroupDir(st, device, child || group.Path == helperMemoryCgroup) {
			return ids, ErrRecoveryRequired
		}
		ids[i] = st.Ino
		if i == 0 {
			for _, name := range []string{"memory.max", "memory.swap.max"} {
				if unix.Fstatat(fd, name, &st, unix.AT_SYMLINK_NOFOLLOW) != unix.ENOENT {
					return ids, ErrRecoveryRequired
				}
			}
			continue
		}
		// Only the helper receives a freeze request. Its children inherit
		// the frozen state, including the empty workload groups.
		request, frozen := "0", "0"
		if frozenHelper {
			switch group.Path {
			case helperMemoryCgroup:
				request, frozen = "1", "1"
			case helperMemoryCgroup + "/supervisor", helperMemoryCgroup + "/persistent", helperMemoryCgroup + "/smoke":
				frozen = "1"
			}
		}
		var controlGID uint32
		if child {
			controlGID = st.Gid
		}
		if !stoppedGroupValue(fd, "memory.max", group.MemoryMax+"\n") || !stoppedGroupValue(fd, "memory.swap.max", group.MemorySwapMax+"\n") ||
			!stoppedGroupValue(fd, "cgroup.type", "domain\n") || !upgradeGroupValue(fd, "cgroup.freeze", request+"\n", controlGID) {
			return ids, ErrRecoveryRequired
		}
		// A freeze request can precede the frozen event. Check both even
		// on the slice, where a freeze affects all descendants.
		populated := "0"
		if group.Path == "/system.slice" || group.Path == helperMemoryCgroup || group.Path == helperMemoryCgroup+"/supervisor" || group.Path == nodeMemoryCgroup && nodePID != 0 {
			populated = "1"
		}
		if !upgradeGroupValue(fd, "cgroup.events", "populated "+populated+"\nfrozen "+frozen+"\n", controlGID) {
			return ids, ErrRecoveryRequired
		}
		if group.Path == "/system.slice" {
			continue // unrelated services can share the slice
		}
		want := ""
		if group.Path == helperMemoryCgroup+"/supervisor" {
			want = strconv.Itoa(pid) + "\n"
		} else if group.Path == nodeMemoryCgroup && nodePID != 0 {
			want = strconv.Itoa(nodePID) + "\n"
		}
		if (group.Path == nodeMemoryCgroup && control != nodeMemoryCgroup) ||
			!stoppedGroupValue(fd, "cgroup.procs", want) || !stoppedGroupChildren(fd, group.Path == helperMemoryCgroup) {
			return ids, ErrRecoveryRequired
		}
	}
	return ids, nil
}

// cgroup.procs lists direct members only. Only the helper may have child
// groups, and only the three whose identities and limits we check separately.
// Match the runtime's 256-entry bound and inspect names relative to the pin.
func stoppedGroupChildren(fd int, helper bool) bool {
	n, err := interruptedOpen(fd, ".", unix.O_DIRECTORY)
	if err != nil {
		return false
	}
	dir := os.NewFile(uintptr(n), ".")
	defer dir.Close()
	names, err := dir.Readdirnames(257)
	if (err != nil && err != io.EOF) || len(names) > 256 {
		return false
	}
	expected := map[string]bool{}
	var parent unix.Stat_t
	if helper {
		if unix.Fstat(fd, &parent) != nil || !upgradeGroupDir(parent, uint64(parent.Dev), true) {
			return false
		}
		expected = map[string]bool{"persistent": true, "smoke": true, "supervisor": true}
	}
	for _, name := range names {
		var st unix.Stat_t
		if unix.Fstatat(fd, name, &st, unix.AT_SYMLINK_NOFOLLOW) != nil {
			return false
		}
		switch st.Mode & unix.S_IFMT {
		case unix.S_IFREG:
		case unix.S_IFDIR:
			if !expected[name] || !stoppedGroupDir(st, uint64(parent.Dev)) || st.Gid != parent.Gid {
				return false
			}
			delete(expected, name)
		default:
			return false
		}
	}
	return len(expected) == 0
}

// systemd can assign the helper's configured group to the delegated
// directory. Its three children can inherit that group. Only the exact
// helper hierarchy may use it, and root must retain exclusive write access.
func helperUpgradeChild(path string) bool {
	switch path {
	case helperMemoryCgroup + "/supervisor", helperMemoryCgroup + "/persistent", helperMemoryCgroup + "/smoke":
		return true
	}
	return false
}

func upgradeGroupDir(st unix.Stat_t, device uint64, helper bool) bool {
	return stoppedGroupDir(st, device) && (st.Gid == 0 || helper && st.Gid == GID)
}

func stoppedGroupDir(st unix.Stat_t, device uint64) bool {
	return uint64(st.Dev) == device && st.Ino != 0 && st.Mode&unix.S_IFMT == unix.S_IFDIR && st.Uid == 0 && st.Mode&0022 == 0
}

func stoppedGroupValue(fd int, name, want string) bool {
	return upgradeGroupValue(fd, name, want, 0)
}

// Only the three helper children inherit their directory group on the
// read-only samples. Requests made against the helper itself stay root:root.
func upgradeGroupValue(fd int, name, want string, controlGID uint32) bool {
	n, err := interruptedOpen(fd, name, 0)
	if err != nil {
		return false
	}
	f := os.NewFile(uintptr(n), name)
	defer f.Close()
	if name == "cgroup.freeze" || name == "cgroup.events" {
		var st unix.Stat_t
		if unix.Fstat(n, &st) != nil || !trustedFreezerSample(st, controlGID) {
			return false
		}
	}
	got, err := io.ReadAll(io.LimitReader(f, int64(len(want)+1)))
	return err == nil && string(got) == want
}

// A blocked preflight can demonstrate liveness only. It cannot authorize
// a restart or establish the generation of a running node.
func validStoppedProbe(reply localhelper.ProbeResponse, before, after time.Time, boot, data string) bool {
	s := reply.Snapshot
	return reply.Version == localhelper.ProtocolVersion && reply.Scope == localhelper.ProbeScope && !reply.Ready &&
		boot != "" && s.BootID == boot && data != "" && s.DataDir == data &&
		!s.ObservedAt.Before(before) && !s.ObservedAt.After(after) &&
		(s.Status == "PreflightPassed" || s.Status == "Blocked" || s.Status == "NeedsReboot")
}

func expectedStoppedUnits(installed Plan) (node, helper, forwarding ServiceState) {
	unitState := "disabled"
	if installed.Config.Installer.EnableService {
		unitState = "enabled"
	}
	node = ServiceState{LoadState: "loaded", ActiveState: "inactive", SubState: "dead", FragmentPath: unitPath(nodeUnitName), UnitFileState: unitState}
	helper = ServiceState{LoadState: "loaded", ActiveState: "active", SubState: "running", FragmentPath: unitPath(helperUnitName), UnitFileState: unitState}
	// The static oneshot remains active across the swap. Its fragment
	// changes, but the upgrade must not run network preparation again.
	// Omit the observation when the plan does not manage forwarding.

	if installed.Forwarding != nil {
		forwarding = ServiceState{LoadState: "loaded", ActiveState: "active", SubState: "exited", FragmentPath: unitPath(networkUnitName), UnitFileState: "static"}
	}
	return node, helper, forwarding
}

// checkTransition carries the last verified stopped hierarchy into the
// controlled start. Only an absent node group may appear. Subsequent
// running samples pin that new inode as part of runningUpgradeUnits.
func (pin stoppedResourceIdentity) checkTransition(root *os.File, proof upgradeHistoricalProof, stopped stoppedUpgradeUnits, live *runningUpgradeUnits) error {
	g := proof.Generation
	env := g.ResourceEnvelope
	if root == nil || !proof.Installed.Config.ResourceEnvelope || env == nil || !env.Valid() || g.CgroupDevice == 0 || stopped.bootID != g.BootID || !stopped.process.pinned() || stopped.process.pid != stopped.helper.MainPID || pin.groups[2] == 0 || pin.groups[2] == g.CgroupInode {
		return ErrRecoveryRequired
	}
	control, pid := stopped.node.control, 0
	if live != nil {
		if !stopped.sameStartHelper(*live) || live.cgroupDevice != g.CgroupDevice || live.cgroupInode != pin.groups[2] || live.supervisorInode != pin.groups[5] || live.nodeInode == 0 || live.node.MainPID <= 1 || live.nodeProcess.pid != live.node.MainPID {
			return ErrRecoveryRequired
		}
		control, pid = live.node.control, live.node.MainPID
		if pin.groups[6] == 0 {
			pin.groups[6] = live.nodeInode
		}
		if pin.groups[6] != live.nodeInode {
			return ErrRecoveryRequired
		}
	}
	groups := [7]hostruntime.ResourceCgroup(env.Cgroups)
	ids, err := readUpgradeGroupMembers(root, groups, g.CgroupDevice, stopped.process.pid, control, false, pid)
	if err != nil || ids != pin.groups {
		return ErrRecoveryRequired
	}
	forwarding, err := readForwardingGroup(root, g.CgroupDevice, ids[1], proof.Installed.Forwarding != nil, stopped.forwarding.control)
	if err != nil || forwarding != pin.forwarding {
		return ErrRecoveryRequired
	}
	return nil
}
