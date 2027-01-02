//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01interrupt && ins01reboot && !ins01rollback && !ins01fleet && !ins01crash

package serviceinstall

import (
	"context"
	"encoding/json"
	"os"
	"reflect"
	"sync/atomic"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// The caller owns the source-file/journal/identity checks, service-manager
// exclusion, fresh unit references and already-claimed fleet handoff. Keep
// all of them through independent qualification and receipt publication.
// Check must remain valid while the deliberately started services run.
type ins01RebootStartInput struct {
	Proof     upgradeHistoricalProof
	Plan      upgradeJournalPlan
	BootID    string
	Source    upgradeJournalStamp
	Preflight string
	Cgroups   *os.File
	Fleet     *hostruntime.FleetHandoff
	Refs      *upgradeUnitRefs
	Stopped   ins01RebootStopped
	Check     func(context.Context) error
	Why       string
	used      atomic.Bool
}

type ins01RebootHelper struct {
	proof                  upgradeHistoricalProof
	plan                   upgradeJournalPlan
	boot                   string
	source                 upgradeJournalStamp
	preflight              string
	stopped                ins01RebootStopped
	lease                  *hostruntime.FleetHandoff
	refs                   *upgradeUnitRefs
	check                  func(context.Context) error
	fleet                  upgradeFleetWindow
	holder                 upgradeHelperProcess
	invocation             string
	sample                 ins01RebootHelperSample
	generation             hostruntime.GenerationObservation
	from                   uint64
	nodeFrom, nodeReturned uint64
	nodeUntil              time.Time
	Why                    string
	ready, failed          bool
	nodeUsed               atomic.Bool
}

func ins01RebootSourceAuthority(proof upgradeHistoricalProof, plan upgradeJournalPlan) bool {
	raw, err := json.Marshal(plan.Authorization)
	return err == nil && plan.Version == 1 && proof.Generation.SHA256() == plan.Binding.GenerationSHA256 &&
		validateUpgradePlanAuthority(plan.Binding, raw, proof.upgradePlanEvidence, proof.IntentTime) == nil &&
		proof.Compat != nil && !proof.Compat.Record.HelperStartWritesState && proof.Generation.ResourceEnvelope == nil &&
		!proof.Installed.Config.ResourceEnvelope && proof.Installed.Forwarding == nil &&
		proof.Installed.Agent.SHA256 == proof.Generation.HelperSHA256
}

func (h *ins01RebootHelper) guard(ctx context.Context) error {
	if h == nil || h.failed || upgradeReviewExpired(ctx) || h.check == nil || h.lease == nil || h.refs == nil ||
		!h.proof.CertificateExpires.After(time.Now()) || !stoppedUpgradeRoot(h.stopped.root) ||
		!h.lease.Intact() || h.refs.check(ctx) != nil || h.check(ctx) != nil || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	boot, err := smallText("/proc/sys/kernel/random/boot_id")
	if err != nil || boot != h.boot || !h.lease.Intact() || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	if h.holder != (upgradeHelperProcess{}) && !h.holder.holdsFleet(ctx, h.lease.HeldBy) {
		return ErrRecoveryRequired
	}
	return nil
}

func startINS01RebootHelper(ctx context.Context, in *ins01RebootStartInput) (result *ins01RebootHelper, failure error) {
	if in == nil || !in.used.CompareAndSwap(false, true) {
		return nil, ErrRecoveryRequired
	}
	in.Why = "reboot-helper-input"
	if upgradeReviewExpired(ctx) || in.Check == nil || in.Fleet == nil || in.Refs == nil || in.Cgroups == nil ||
		!bootPattern.MatchString(in.BootID) || in.BootID == in.Proof.Generation.BootID || !ins01RebootSourceAuthority(in.Proof, in.Plan) ||
		in.Source.Dev == 0 || in.Source.Ino == 0 || in.Source.Size <= 0 || in.Source.Size > 512<<20 ||
		in.Stopped.root != in.Cgroups || in.Stopped.boot != in.BootID || in.Stopped.installation != in.Proof.Installed.Digest ||
		!in.Proof.CertificateExpires.After(time.Now()) || len(in.Preflight) == 0 || len(in.Preflight) > maxJSON ||
		!matchesSourcePolicy(in.Proof.upgradePlanEvidence, []byte(in.Preflight)) {
		return nil, ErrRecoveryRequired
	}
	// Detach nested historical data before invoking the caller's guard.
	var proof upgradeHistoricalProof
	var plan upgradeJournalPlan
	p, err := json.Marshal(in.Proof)
	j, planErr := json.Marshal(in.Plan)
	if err != nil || planErr != nil || decode(p, &proof) != nil || decode(j, &plan) != nil {
		return nil, ErrRecoveryRequired
	}
	h := &ins01RebootHelper{proof: proof, plan: plan, boot: in.BootID, source: in.Source, preflight: in.Preflight, stopped: in.Stopped, lease: in.Fleet, refs: in.Refs, check: in.Check}
	defer func() {
		if failure != nil {
			h.failed = true
		}
	}()
	h.fleet = upgradeFleetWindow{pin: h.lease, held: true, authority: h.guard}
	ctx, cancel := context.WithDeadline(ctx, proof.CertificateExpires)
	defer cancel()
	ctx, end := context.WithTimeout(ctx, helperBudgetUsec*time.Microsecond)
	defer end()
	in.Why = "reboot-helper-stopped"
	if h.fleet.check(ctx) != nil {
		return nil, ErrRecoveryRequired
	}
	stopped, err := observeINS01RebootStopped(ctx, proof.Installed, h.boot, h.stopped.root)
	if err != nil || stopped != h.stopped || h.fleet.check(ctx) != nil {
		return nil, ErrRecoveryRequired
	}
	h.from, err = nodeHealthUsec()
	if err != nil || h.from == 0 || stopped.node.changed > h.from || stopped.helper.changed > h.from {
		return nil, ErrRecoveryRequired
	}
	last := h.from
	live := func(step context.Context) bool {
		now, err := nodeHealthUsec()
		if err != nil || now < last || now-h.from >= helperBudgetUsec || upgradeReviewExpired(step) {
			return false
		}
		last = now
		return true
	}
	in.Why = "reboot-helper-dispatch"
	err = h.fleet.start(ctx, live, func(step context.Context, release func(context.Context) error) error {
		gate, err := h.lease.BeginStartGate()
		if err != nil {
			return ErrRecoveryRequired
		}
		before, err := observeINS01RebootStopped(step, proof.Installed, h.boot, h.stopped.root)
		if err != nil || before != h.stopped || h.guard(step) != nil || !live(step) {
			gate.Abort()
			return ErrRecoveryRequired
		}
		handoff := activationHandoff{stamp: h.source, release: release,
			observe: func(c context.Context, pid int) (upgradeHelperProcess, activatingHelper, error) {
				proc, active, err := observeActivatingHelper(c, pid, proof.Installed.Agent.SHA256, h.boot)
				if err != nil || !live(c) || active.unit.started < h.from || active.unit.changed > last || h.guard(c) != nil {
					return upgradeHelperProcess{}, activatingHelper{}, ErrRecoveryRequired
				}
				return proc, active, nil
			},
			accept: func(c context.Context, proc upgradeHelperProcess, invocation string) error {
				if h.fleet.held || h.holder != (upgradeHelperProcess{}) || !proc.pinned() || proc.executable != h.source ||
					!upgradeID.MatchString(invocation) || invocation == "00000000000000000000000000000000" || !live(c) {
					return ErrRecoveryRequired
				}
				h.holder, h.invocation = proc, invocation
				return h.guard(c)
			}}
		return handoff.dispatch(step, gate, func(c context.Context) error {
			// Only this bounded command runs on dispatchGatedHelper's worker.
			// All authority, deadline and fleet checks remain synchronous.
			return runUpgradeUnitJob(c, "start", helperUnitName)
		})
	})
	if err != nil || h.fleet.held || h.holder == (upgradeHelperProcess{}) || !live(ctx) || h.guard(ctx) != nil {
		return nil, ErrRecoveryRequired
	}
	in.Why = "reboot-helper-observation"
	first, err := observeINS01RebootHelper(ctx, proof.Installed, h.stopped)
	if err != nil || !h.matchesHelper(first, last) || h.guard(ctx) != nil || !live(ctx) {
		return nil, ErrRecoveryRequired
	}
	g, err := runningHelperGeneration(ctx, first.process.pid)
	in.Why = "reboot-helper-generation-probe"
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	in.Why = "reboot-helper-generation-compare"
	if compareRebootGenerationAtMount(proof, plan, g, h.boot, first.device, first.inode, h.preflight, first.dataMount.id) != nil {
		want := proof.Generation
		want.BootID, want.CgroupDevice, want.CgroupInode = h.boot, first.device, first.inode
		if policy, policyErr := rebootPreflightPolicy(proof, h.preflight, first.dataMount.id); policyErr == nil {
			want.PreflightPolicySHA256 = policy
		}
		a, b := reflect.ValueOf(want), reflect.ValueOf(g.Generation)
		for i := 0; i < a.NumField(); i++ {
			if !reflect.DeepEqual(a.Field(i).Interface(), b.Field(i).Interface()) {
				in.Why += "-" + a.Type().Field(i).Name
				break
			}
		}
		return nil, ErrRecoveryRequired
	}
	in.Why = "reboot-helper-generation-guard"
	if h.guard(ctx) != nil || !live(ctx) {
		return nil, ErrRecoveryRequired
	}
	in.Why = "reboot-helper-generation-readback"
	second, err := observeINS01RebootHelper(ctx, proof.Installed, h.stopped)
	if err != nil || second != first || h.guard(ctx) != nil || !live(ctx) {
		return nil, ErrRecoveryRequired
	}
	h.sample, h.generation, h.ready = first, g, true
	in.Why = ""
	return h, nil
}

func (h *ins01RebootHelper) matchesHelper(s ins01RebootHelperSample, now uint64) bool {
	if h == nil || h.failed {
		return false
	}
	_, helper, _ := expectedStoppedUnits(h.proof.Installed)
	helper.MainPID = s.process.pid
	return s.boot == h.boot && s.node == h.stopped.node && s.process == h.holder && s.process.pinned() &&
		s.process.digest == h.proof.Installed.Agent.SHA256 && s.process.executable == h.source &&
		s.helper.ServiceState == helper && s.helper.control == helperMemoryCgroup && s.helper.validInvocation() && s.helper.invocation == h.invocation &&
		s.helper.started >= h.from && s.helper.changed <= now && s.device == h.stopped.device && s.inode != 0 &&
		s.totalMemory > 0 && s.totalMemory == h.stopped.totalMemory &&
		validateMemoryBudget(h.proof.Installed, s.totalMemory) == nil && s.dataMount.valid() && (!h.ready || s.dataMount == h.sample.dataMount)
}

func (h *ins01RebootHelper) recheckStopped(ctx context.Context) error {
	if h == nil || !h.ready || h.guard(ctx) != nil {
		return ErrRecoveryRequired
	}
	first, err := observeINS01RebootHelper(ctx, h.proof.Installed, h.stopped)
	if err != nil || first != h.sample || h.guard(ctx) != nil {
		return ErrRecoveryRequired
	}
	g, err := runningHelperGeneration(ctx, first.process.pid)
	if err != nil || !reflect.DeepEqual(g, h.generation) || compareRebootGenerationAtMount(h.proof, h.plan, g, h.boot, first.device, first.inode, h.preflight, first.dataMount.id) != nil || h.guard(ctx) != nil {
		return ErrRecoveryRequired
	}
	second, err := observeINS01RebootHelper(ctx, h.proof.Installed, h.stopped)
	if err != nil || second != first || h.guard(ctx) != nil {
		return ErrRecoveryRequired
	}
	return nil
}

// The callback independently verifies/arms the ordinary authenticated node
// heartbeat immediately before dispatch. It does not supply credentials or
// generation evidence. A failed or uncertain start never permits a retry.
func startINS01RebootNode(ctx context.Context, h *ins01RebootHelper, beforeDispatch func(context.Context, *ins01RebootHelper) error,
	awaitStartup func(context.Context, string, func(context.Context) error) error) (units runningUpgradeUnits, failure error) {
	if h == nil || !h.nodeUsed.CompareAndSwap(false, true) {
		return runningUpgradeUnits{}, ErrRecoveryRequired
	}
	defer func() {
		if failure != nil {
			h.failed = true
		}
	}()
	h.Why = "reboot-node-input"
	if beforeDispatch == nil || awaitStartup == nil || !h.ready {
		return runningUpgradeUnits{}, ErrRecoveryRequired
	}
	h.Why = "reboot-node-stopped"
	if h.recheckStopped(ctx) != nil {
		return runningUpgradeUnits{}, ErrRecoveryRequired
	}
	h.nodeUntil = time.Now().Add(180 * time.Second)
	if h.proof.CertificateExpires.Before(h.nodeUntil) {
		h.nodeUntil = h.proof.CertificateExpires
	}
	step, cancel := context.WithDeadline(ctx, h.nodeUntil)
	defer cancel()
	h.Why = "reboot-node-prepare"
	if beforeDispatch(step, h) != nil {
		return runningUpgradeUnits{}, ErrRecoveryRequired
	}
	h.Why = "reboot-node-prepared-readback"
	if h.recheckStopped(step) != nil {
		return runningUpgradeUnits{}, ErrRecoveryRequired
	}
	var err error
	h.Why = "reboot-node-dispatch-clock"
	h.nodeFrom, err = nodeHealthUsec()
	if err != nil || h.nodeFrom < h.sample.helper.changed {
		return runningUpgradeUnits{}, ErrRecoveryRequired
	}
	h.Why = "reboot-node-dispatch-guard"
	if h.guard(step) != nil {
		return runningUpgradeUnits{}, ErrRecoveryRequired
	}
	h.Why = "reboot-node-dispatch"
	if runUpgradeUnitJob(step, "start", nodeUnitName) != nil {
		return runningUpgradeUnits{}, ErrRecoveryRequired
	}
	h.Why = "reboot-node-return-clock"
	h.nodeReturned, err = nodeHealthUsec()
	if err != nil || h.nodeReturned < h.nodeFrom {
		return runningUpgradeUnits{}, ErrRecoveryRequired
	}
	h.Why = "reboot-node-return-guard"
	if h.guard(step) != nil {
		return runningUpgradeUnits{}, ErrRecoveryRequired
	}
	// Type=simple reports the fork before the child has switched to the
	// service UID and executed the node. Pin both unit invocations and hold
	// both pidfds while the node posts its first heartbeat and runs smoke.
	// A generation request during smoke would compete for the same helper.
	h.Why = "reboot-node-startup-units"
	read := func(c context.Context) (runningUpgradeUnits, error) {
		return readRunningUpgradeUnits(c, h.proof.Installed, h.boot, showRunningUpgradeUnit)
	}
	first, err := read(step)
	if err != nil || !h.matchesStartup(first) {
		return runningUpgradeUnits{}, ErrRecoveryRequired
	}
	h.Why = "reboot-node-startup-lifetime"
	units, err = withRunningProcesses(step, first.node.MainPID, first.helper.MainPID, func() (runningUpgradeUnits, error) {
		check := func(c context.Context) error {
			if h.guard(c) != nil {
				h.Why = "reboot-node-startup-guard"
				return ErrRecoveryRequired
			}
			current, err := read(c)
			if err != nil || current != first || h.guard(c) != nil {
				h.Why = "reboot-node-startup-continuity"
				return ErrRecoveryRequired
			}
			return nil
		}
		h.Why = "reboot-node-startup-qualification"
		if check(step) != nil || awaitStartup(step, first.node.invocation, check) != nil || check(step) != nil {
			return runningUpgradeUnits{}, ErrRecoveryRequired
		}
		h.Why = "reboot-node-observation"
		got, err := observeRunningUpgrade(step, h.proof.Installed, h.proof.Installed.Agent.SHA256)
		if err != nil || got.node != first.node || got.helper != first.helper {
			return runningUpgradeUnits{}, ErrRecoveryRequired
		}
		h.Why = "reboot-node-lifetime"
		return got, nil
	})
	if err != nil {
		return runningUpgradeUnits{}, ErrRecoveryRequired
	}
	if !h.matchesRunning(units) {
		h.Why = "reboot-node-match-" + h.runningMismatch(units)
		return runningUpgradeUnits{}, ErrRecoveryRequired
	}
	if h.reobserve(step, units) != nil {
		return runningUpgradeUnits{}, ErrRecoveryRequired
	}
	h.Why = ""
	return units, nil
}

func (h *ins01RebootHelper) matchesStartup(u runningUpgradeUnits) bool {
	if h == nil || h.failed {
		return false
	}
	node, _, _ := expectedStoppedUnits(h.proof.Installed)
	node.ActiveState, node.SubState, node.MainPID = "active", "running", u.node.MainPID
	return h.ready && h.nodeUsed.Load() && h.nodeFrom != 0 && h.nodeReturned >= h.nodeFrom &&
		u.bootID == h.boot && u.helper == h.sample.helper && u.node.MainPID > 1 && u.node.MainPID != u.helper.MainPID &&
		u.node.ServiceState == node && u.node.control == nodeMemoryCgroup && u.node.validInvocation() && u.node.invocation != h.invocation &&
		u.node.started >= h.nodeFrom && u.node.changed <= h.nodeReturned && u.forwarding == (upgradeUnitObservation{})
}

func (h *ins01RebootHelper) matchesRunning(u runningUpgradeUnits) bool {
	return h.matchesStartup(u) && u.process == h.sample.process &&
		u.cgroupDevice == h.sample.device && u.cgroupInode == h.sample.inode && u.nodeInode != 0 && u.supervisorInode != 0 &&
		u.nodeProcess.pinned() && u.nodeProcess.pid == u.node.MainPID && u.nodeProcess.pid != u.process.pid &&
		u.nodeProcess.start > u.process.start && u.nodeProcess.digest == h.proof.Installed.Agent.SHA256 &&
		u.nodeProcess.executable == h.source
}

// Diagnostic only: matchesRunning remains the acceptance decision. Report
// field names/categories, never process details or serialized evidence.
func (h *ins01RebootHelper) runningMismatch(u runningUpgradeUnits) string {
	if h == nil || h.failed || !h.ready || !h.nodeUsed.Load() {
		return "state"
	}
	if h.nodeFrom == 0 || h.nodeReturned < h.nodeFrom {
		return "dispatch-window"
	}
	if u.bootID != h.boot {
		return "boot"
	}
	for _, pair := range []struct {
		name      string
		got, want any
	}{
		{"helper", u.helper, h.sample.helper},
		{"helper-process", u.process, h.sample.process},
	} {
		a, b := reflect.ValueOf(pair.got), reflect.ValueOf(pair.want)
		for i := 0; i < a.NumField(); i++ {
			// Equal also permits comparison of these private fields.
			if !a.Field(i).Equal(b.Field(i)) {
				return pair.name + "-" + a.Type().Field(i).Name
			}
		}
	}
	if u.cgroupDevice != h.sample.device || u.cgroupInode != h.sample.inode || u.nodeInode == 0 || u.supervisorInode == 0 {
		return "cgroup"
	}
	node, _, _ := expectedStoppedUnits(h.proof.Installed)
	node.ActiveState, node.SubState, node.MainPID = "active", "running", u.node.MainPID
	if u.node.ServiceState != node || u.node.control != nodeMemoryCgroup {
		return "node-unit"
	}
	if !u.node.validInvocation() || u.node.invocation == h.invocation {
		return "node-invocation"
	}
	if u.node.started < h.nodeFrom {
		return "node-started"
	}
	if u.node.changed > h.nodeReturned {
		return "node-changed"
	}
	if !u.nodeProcess.pinned() || u.nodeProcess.pid != u.node.MainPID || u.nodeProcess.pid == u.process.pid {
		return "node-process"
	}
	if u.nodeProcess.start <= u.process.start {
		return "node-process-start"
	}
	if u.nodeProcess.digest != h.proof.Installed.Agent.SHA256 || u.nodeProcess.executable != h.source {
		return "node-executable"
	}
	if u.forwarding != (upgradeUnitObservation{}) {
		return "forwarding"
	}
	return "unknown"
}

// Repeat after qualification and around final evidence publication. A later
// identical-looking invocation cannot heal an observation lost earlier.
func (h *ins01RebootHelper) reobserve(ctx context.Context, expected runningUpgradeUnits) (failure error) {
	if h == nil || h.failed {
		return ErrRecoveryRequired
	}
	defer func() {
		if failure != nil {
			h.failed = true
		}
	}()
	if !h.matchesRunning(expected) {
		h.Why = "reboot-node-reobserve-match-" + h.runningMismatch(expected)
		return ErrRecoveryRequired
	}
	h.Why = "reboot-node-reobserve-deadline"
	if h.nodeUntil.IsZero() || !time.Now().Before(h.nodeUntil) {
		return ErrRecoveryRequired
	}
	h.Why = "reboot-node-reobserve-guard"
	if h.guard(ctx) != nil {
		return ErrRecoveryRequired
	}
	step, cancel := context.WithDeadline(ctx, h.nodeUntil)
	defer cancel()
	h.Why = "reboot-node-reobserve-mount"
	mount, err := observeINS01RebootDataMount(step, expected.process, h.proof.Installed, h.boot)
	if err != nil || mount != h.sample.dataMount {
		return ErrRecoveryRequired
	}
	observations := 0
	reader := runningReportReview{
		observe: func(c context.Context, installed Plan, digest string) (runningUpgradeUnits, error) {
			phase := "first"
			if observations != 0 {
				phase = "last"
			}
			observations++
			h.Why = "reboot-node-reobserve-" + phase + "-observation"
			u, err := observeRunningUpgrade(c, installed, digest)
			if err == nil {
				h.Why = "reboot-node-reobserve-" + phase + "-comparison"
			}
			return u, err
		},
		generation: func(c context.Context, pid int) (hostruntime.GenerationObservation, error) {
			h.Why = "reboot-node-reobserve-generation-probe"
			g, err := runningHelperGeneration(c, pid)
			if err == nil {
				h.Why = "reboot-node-reobserve-generation-validity"
			}
			return g, err
		},
	}
	h.Why = "reboot-node-reobserve-processes"
	got, err := reader.compareProcesses(step, h.proof.Installed, h.boot, h.source,
		func(g hostruntime.GenerationObservation) bool {
			h.Why = "reboot-node-reobserve-generation-comparison"
			return reflect.DeepEqual(g, h.generation) && compareRebootGenerationAtMount(h.proof, h.plan, g, h.boot, expected.cgroupDevice, expected.cgroupInode, h.preflight, mount.id) == nil
		}, func(current runningUpgradeUnits) error {
			h.Why = "reboot-node-reobserve-current-comparison"
			if current != expected {
				return ErrRecoveryRequired
			}
			if !h.matchesRunning(current) {
				h.Why = "reboot-node-reobserve-current-" + h.runningMismatch(current)
				return ErrRecoveryRequired
			}
			h.Why = "reboot-node-reobserve-current-guard"
			if h.guard(step) != nil {
				return ErrRecoveryRequired
			}
			return nil
		})
	if err != nil {
		return ErrRecoveryRequired
	}
	h.Why = "reboot-node-reobserve-digest"
	if got != h.generation.SHA256 {
		return ErrRecoveryRequired
	}
	h.Why = "reboot-node-reobserve-final-guard"
	if h.guard(step) != nil || !time.Now().Before(h.nodeUntil) {
		return ErrRecoveryRequired
	}
	h.Why = "reboot-node-reobserve-mount-readback"
	again, err := observeINS01RebootDataMount(step, expected.process, h.proof.Installed, h.boot)
	if err != nil || again != mount || h.guard(step) != nil {
		return ErrRecoveryRequired
	}
	h.Why = ""
	return nil
}
