//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && (ins01rollback || ins01fleet)

package serviceinstall

import (
	"context"
	"os"
	"reflect"
	"strconv"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"golang.org/x/sys/unix"
)

// INS01RuntimeSample is a value copy of one read of the delegated runtime.
// Its generation and installation digest refer to the active binary. Both
// observations retain the same canonical launch observation digest.
type INS01RuntimeSample struct {
	ObservationSHA256, InstallationSHA256      string
	GenerationSHA256, UnitsSHA256              string
	PolicySHA256, ExecutableSHA256             string
	BootID, HelperInvocation, NodeInvocation   string
	HelperPID, NodePID                         int
	HelperStartTicks, NodeStartTicks           uint64
	ObservedUsec, CgroupDevice, HostTotalBytes uint64
	Fleet                                      hostruntime.FleetLimits
	QualificationReserve                       hostruntime.QualificationReserve
	Groups                                     [7]INS01RuntimeGroup
}

// Counts are the values checked by readUpgradeGroupMembers. The root and
// system.slice are shared, so -1 means membership and children were not
// assessed there. SolePID is zero unless exactly one process was checked.
type INS01RuntimeGroup struct {
	hostruntime.ResourceCgroup
	Inode                             uint64
	DirectProcs, ChildGroups, SolePID int
}

func (a INS01RuntimeSample) sameRuntimeControls(b INS01RuntimeSample, first, last runningUpgradeUnits) bool {
	if a.ObservationSHA256 != b.ObservationSHA256 ||
		a.PolicySHA256 != b.PolicySHA256 || a.HostTotalBytes != b.HostTotalBytes ||
		a.Fleet != b.Fleet || a.QualificationReserve != b.QualificationReserve || a.BootID != b.BootID ||
		a.CgroupDevice != b.CgroupDevice || a.GenerationSHA256 == b.GenerationSHA256 ||
		a.ObservedUsec == 0 || a.ObservedUsec >= last.helper.started || a.ObservedUsec >= last.node.started ||
		b.ObservedUsec < last.helper.started || b.ObservedUsec < last.node.started ||
		a.HelperInvocation == b.HelperInvocation || a.NodeInvocation == b.NodeInvocation ||
		a.HelperInvocation == b.NodeInvocation || a.NodeInvocation == b.HelperInvocation ||
		a.HelperStartTicks >= b.HelperStartTicks || a.NodeStartTicks >= b.NodeStartTicks ||
		!a.matchesUnits(first) || !b.matchesUnits(last) {
		return false
	}
	for i, g := range a.Groups {
		next := b.Groups[i]
		if g.ResourceCgroup != next.ResourceCgroup || i < 2 && g.Inode != next.Inode {
			return false
		}
	}
	return a.Groups[2].Inode != b.Groups[2].Inode
}

func (a INS01RuntimeSample) matchesUnits(u runningUpgradeUnits) bool {
	for i, g := range a.Groups {
		if g.Inode == 0 || g != ins01RuntimeGroup(i, g.ResourceCgroup, g.Inode, u) {
			return false
		}
	}
	return a.UnitsSHA256 == u.stageUnitsDigest() && a.BootID == u.bootID && a.CgroupDevice == u.cgroupDevice &&
		a.HelperPID == u.helper.MainPID && a.NodePID == u.node.MainPID && a.HelperStartTicks == u.process.start &&
		a.NodeStartTicks == u.nodeProcess.start && a.HelperInvocation == u.helper.invocation && a.NodeInvocation == u.node.invocation &&
		a.Groups[2].Inode == u.cgroupInode && a.Groups[5].Inode == u.supervisorInode && a.Groups[6].Inode == u.nodeInode
}

// Reconstruct from the approved canonical input on each read. A forward
// launch takes both samples outside the concurrent observer window. The
// rollback fixture still requires its original serialized generation pin.
func (d *ins01LaunchDraft) runtimeEvidence(ctx context.Context) (upgradePlanEvidence, upgradeJournalPlan, error) {
	var e upgradePlanEvidence
	var j upgradeJournalPlan
	if d == nil || upgradeReviewExpired(ctx) || INS01RollbackPair && ctx.Value(ins01GenerationKey{}) == nil || d.in.protected == nil ||
		d.in.protected(ctx) != nil || !stoppedUpgradeRoot(d.in.root) || !d.next.canonicalRecords(&j, &e) ||
		hash([]byte(d.next.Observation)) != d.scope.observation ||
		e.Installed.Digest != d.scope.installation || e.NodeID != d.scope.node || e.Generation.SHA256() != d.scope.generation ||
		e.Generation.CgroupInode != d.source.cgroupInode || e.Generation.BootID != d.scope.boot ||
		e.Installed.Agent.SHA256 != ins01CycleAgent || e.Generation.HelperSHA256 != ins01CycleAgent ||
		e.Installed.Forwarding != nil || e.Generation.ResourceEnvelope != nil || e.Installed.Config.ResourceEnvelope ||
		e.Installed.Config.ResourcePolicy == nil || e.Installed.Config.Runtime == nil || !e.Generation.ValidQualificationGeneration() {
		return upgradePlanEvidence{}, upgradeJournalPlan{}, ErrRecoveryRequired
	}
	return e, j, nil
}

// The original executable is active both before launch and after rollback.
// The signed generation permits only the new helper inode on restoration.
func (d *ins01LaunchDraft) sourceRuntimeSample(ctx context.Context, live runningUpgradeUnits, generation string) (INS01RuntimeSample, error) {
	e, _, err := d.runtimeEvidence(ctx)
	if err != nil {
		return INS01RuntimeSample{}, ErrRecoveryRequired
	}
	e.Generation.CgroupInode = live.cgroupInode
	return d.readRuntimeSample(ctx, e, live, generation)
}

func (d *ins01LaunchDraft) readRuntimeSample(ctx context.Context, e upgradePlanEvidence, live runningUpgradeUnits, generation string) (INS01RuntimeSample, error) {
	var zero, sample INS01RuntimeSample
	if d == nil || upgradeReviewExpired(ctx) || e.Generation.CgroupInode != live.cgroupInode || e.Generation.SHA256() != generation ||
		e.Generation.HelperSHA256 != e.Installed.Agent.SHA256 ||
		e.Installed.Config.ResourcePolicy == nil || e.Installed.Config.Runtime == nil || !e.Generation.ValidQualificationGeneration() ||
		!live.helper.validInvocation() || !live.node.validInvocation() || live.helper.invocation == live.node.invocation ||
		live.bootID != d.scope.boot || live.cgroupDevice != e.Generation.CgroupDevice || live.cgroupInode == 0 ||
		!live.process.pinned() || !live.nodeProcess.pinned() || live.process.executable != live.nodeProcess.executable ||
		live.process.pid != live.helper.MainPID || live.nodeProcess.pid != live.node.MainPID ||
		live.process.digest != e.Installed.Agent.SHA256 || live.nodeProcess.digest != e.Installed.Agent.SHA256 {
		return zero, ErrRecoveryRequired
	}
	cfg := e.Installed.Config
	r := cfg.Runtime
	fleet, err := hostruntime.PinFleetHandoff(r.Capacity)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	// The same pidfds span both fresh systemd reads and the full control
	// sample. No generation request, executable rehash or nested reader lock.
	_, err = withRunningProcesses(ctx, live.node.MainPID, live.helper.MainPID, func() (runningUpgradeUnits, error) {
		err := withUpgradeSample(ctx, func() error {
			current := func() bool {
				boot, err := smallText("/proc/sys/kernel/random/boot_id")
				if err != nil || boot != live.bootID || !stoppedUpgradeRoot(d.in.root) {
					return false
				}
				u, err := readRunningUpgradeUnits(ctx, e.Installed, boot, showRunningUpgradeUnit)
				return err == nil && u.helper == live.helper && u.node == live.node && u.forwarding == live.forwarding &&
					live.process.holdsFleet(ctx, fleet.HeldBy) && ins01RuntimeNodeCurrent(live.nodeProcess)
			}
			if !current() {
				return ErrRecoveryRequired
			}
			env, err := hostruntime.ObserveUpgradeControls(ctx, *cfg.ResourcePolicy, r.Capacity, r.QualificationReserve, live.process.digest, live.process.pid)
			if err != nil || !ins01RuntimeControls(e, env) {
				return ErrRecoveryRequired
			}
			at, err := nodeHealthUsec()
			if err != nil || at < live.helper.started || at < live.node.started {
				return ErrRecoveryRequired
			}
			groups, err := ins01RuntimeGroups(d.in.root, [7]hostruntime.ResourceCgroup(env.Cgroups), live)
			if err != nil || !current() {
				return ErrRecoveryRequired
			}
			sample = INS01RuntimeSample{
				ObservationSHA256: d.scope.observation, InstallationSHA256: e.Installed.Digest,
				GenerationSHA256: generation, UnitsSHA256: live.stageUnitsDigest(),
				PolicySHA256: env.PolicySHA256(), ExecutableSHA256: env.NodeExecutableSHA256,
				BootID: live.bootID, HelperInvocation: live.helper.invocation, NodeInvocation: live.node.invocation,
				HelperPID: live.process.pid, NodePID: live.nodeProcess.pid,
				HelperStartTicks: live.process.start, NodeStartTicks: live.nodeProcess.start,
				ObservedUsec: at, CgroupDevice: live.cgroupDevice, HostTotalBytes: env.HostTotalBytes,
				Fleet: env.Fleet, Groups: groups,
			}
			if env.QualificationReserve != nil {
				sample.QualificationReserve = *env.QualificationReserve
			}
			return nil
		})
		return live, err
	})
	if fleet.Close() != nil || err != nil || !sample.matchesUnits(live) || d.in.protected(ctx) != nil || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	return sample, nil
}

func ins01RuntimeNodeCurrent(p upgradeHelperProcess) bool {
	dir := "/proc/" + strconv.Itoa(p.pid)
	stat, e1 := boundedMemoryRead(dir + "/stat")
	status, e2 := boundedMemoryRead(dir + "/status")
	ticks, e3 := upgradeProcessStart(p.pid, stat, status, UID)
	var st unix.Stat_t
	return e1 == nil && e2 == nil && e3 == nil && ticks == p.start &&
		unix.Stat(dir+"/exe", &st) == nil && interruptedStamp(st) == p.executable
}

func ins01RuntimeControls(e upgradePlanEvidence, env *hostruntime.ResourceEnvelope) bool {
	cfg := e.Installed.Config
	return cfg.ResourcePolicy != nil && cfg.Runtime != nil && env != nil && env.Valid() && len(env.Cgroups) == 7 &&
		env.NodeExecutableSHA256 == e.Installed.Agent.SHA256 && env.HostTotalBytes == e.Host.MemoryTotalBytes &&
		env.Policy == *cfg.ResourcePolicy && env.Fleet == cfg.Runtime.Capacity &&
		reflect.DeepEqual(env.QualificationReserve, cfg.Runtime.QualificationReserve)
}

func ins01RuntimeGroups(root *os.File, controls [7]hostruntime.ResourceCgroup, live runningUpgradeUnits) ([7]INS01RuntimeGroup, error) {
	var groups [7]INS01RuntimeGroup
	if root == nil || live.process.pid <= 1 || live.node.MainPID <= 1 || live.node.control != nodeMemoryCgroup {
		return groups, ErrRecoveryRequired
	}
	ids, err := readUpgradeGroupMembers(root, controls, live.cgroupDevice, live.process.pid, live.node.control, false, live.node.MainPID)
	if err != nil || ids[2] != live.cgroupInode || ids[5] != live.supervisorInode || ids[6] != live.nodeInode {
		return groups, ErrRecoveryRequired
	}
	for i, id := range ids {
		if id == 0 {
			return [7]INS01RuntimeGroup{}, ErrRecoveryRequired
		}
		groups[i] = ins01RuntimeGroup(i, controls[i], id, live)
	}
	return groups, nil
}

// Encode only the facts checked by exact cgroup.procs, cgroup.events and
// directory comparisons. ResourceEnvelope.Valid fixes the seven path slots.
func ins01RuntimeGroup(i int, control hostruntime.ResourceCgroup, id uint64, live runningUpgradeUnits) INS01RuntimeGroup {
	g := INS01RuntimeGroup{ResourceCgroup: control, Inode: id}
	switch i {
	case 0, 1:
		g.DirectProcs, g.ChildGroups = -1, -1
	case 2:
		g.ChildGroups = 3
	case 5:
		g.DirectProcs, g.SolePID = 1, live.process.pid
	case 6:
		g.DirectProcs, g.SolePID = 1, live.node.MainPID
	}
	return g
}
