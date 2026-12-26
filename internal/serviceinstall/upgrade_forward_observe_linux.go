package serviceinstall

import (
	"context"
	"os"
	"reflect"
	"strconv"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/installer"
)

// One window, one observed hierarchy. The helper must never be probed on
// its socket while frozen. Cleanup uses the independent ownership check
// even when a service observation fails or the caller cancels.
func bindForwardObservations(root *os.File, e upgradePlanEvidence, controls *hostruntime.ResourceEnvelope, generation func(context.Context, int) (hostruntime.GenerationObservation, error), stack func(context.Context, int) (hostruntime.StoppedStackObservation, error), helper upgradeHelperProcess, observe func(context.Context) (stoppedUpgradeUnits, error), frozen func(context.Context, string) error, probe upgradeNodeProbe, host func(context.Context, installer.Config) (installer.Snapshot, error), clock func() time.Time, w upgradeFreezeWindow) (upgradeFreezeWindow, error) {
	g := e.Generation
	cfg := e.Installed.Config
	if cfg.ResourceEnvelope != (g.ResourceEnvelope != nil) || cfg.ResourcePolicy == nil || cfg.Runtime == nil || controls == nil || !controls.Valid() ||
		controls.NodeExecutableSHA256 != g.HelperSHA256 || controls.Policy != *cfg.ResourcePolicy || controls.Fleet != cfg.Runtime.Capacity || controls.HostTotalBytes != e.Host.MemoryTotalBytes ||
		!reflect.DeepEqual(controls.QualificationReserve, cfg.Runtime.QualificationReserve) || g.ResourceEnvelope != nil && (controls != g.ResourceEnvelope || stack == nil) || g.ResourceEnvelope == nil && generation == nil {
		return upgradeFreezeWindow{}, ErrRecoveryRequired
	}
	if root == nil || observe == nil || frozen == nil || probe == nil || host == nil || clock == nil || !helper.pinned() || helper.digest != g.HelperSHA256 ||
		!g.ValidQualificationGeneration() || g.CgroupDevice == 0 || g.CgroupInode == 0 ||
		w.freeze == nil || w.thaw == nil || w.owner == nil || w.check != nil || w.inventory != nil || w.revalidate != nil || w.drained != nil || w.intent != nil {
		return upgradeFreezeWindow{}, ErrRecoveryRequired
	}
	// Pin the original helper stack before any callbacks. The original
	// delegated cgroup must survive thaw with its inode unchanged.
	expectedStack := g.StoppedStackSHA256()
	if g.ResourceEnvelope != nil && expectedStack == "" {
		return upgradeFreezeWindow{}, ErrRecoveryRequired
	}
	groups := [7]hostruntime.ResourceCgroup(controls.Cgroups)
	if limit, ok := helperMemoryLimit(e.Installed); ok && groups[2].MemoryMax != strconv.FormatUint(limit, 10) {
		return upgradeFreezeWindow{}, ErrRecoveryRequired
	}
	total := controls.HostTotalBytes
	var first stoppedUpgradeUnits
	var ids [7]uint64
	var forwardingID uint64
	var control string
	sample := func(ctx context.Context, isFrozen bool) error {
		if upgradeReviewExpired(ctx) {
			return ErrRecoveryRequired
		}
		o, err := observe(ctx)
		if err != nil || upgradeReviewExpired(ctx) || o.process != helper || !o.validServices(e.Installed, helper.pid) ||
			o.bootID != g.BootID || len(o.meminfo) > 65536 || len(o.nodeMemory) > 4096 {
			return ErrRecoveryRequired
		}
		got, err := memoryTotal([]byte(o.meminfo))
		if err != nil || got != total {
			return ErrRecoveryRequired
		}
		o.meminfo = ""
		props, err := memoryProperties([]byte(o.nodeMemory))
		if err != nil || props["MainPID"] != "0" || props["ControlGroup"] != o.node.control || props["MemoryMax"] != groups[6].MemoryMax || props["MemorySwapMax"] != "0" {
			return ErrRecoveryRequired
		}
		current, err := readUpgradeGroups(root, groups, g.CgroupDevice, helper.pid, props["ControlGroup"], isFrozen)
		if err != nil || current[2] != g.CgroupInode || upgradeReviewExpired(ctx) {
			return ErrRecoveryRequired
		}
		forwarding, err := readForwardingGroup(root, g.CgroupDevice, current[1], e.Installed.Forwarding != nil, o.forwarding.control)
		if err != nil || upgradeReviewExpired(ctx) {
			return ErrRecoveryRequired
		}
		if ids[2] == 0 {
			if isFrozen {
				return ErrRecoveryRequired
			}
			first, ids, control, forwardingID = o, current, props["ControlGroup"], forwarding
		} else if o != first || current != ids || forwarding != forwardingID {
			return ErrRecoveryRequired
		}
		return nil
	}
	w.check = func(ctx context.Context) error { return sample(ctx, false) }
	w.inventory = func(ctx context.Context) error {
		if sample(ctx, true) != nil || !w.forwardAllowed(ctx) || frozen(ctx, control) != nil {
			return ErrRecoveryRequired
		}
		return sample(ctx, true)
	}
	thaw := w.thaw
	w.thaw = func(ctx context.Context) error {
		if thaw(ctx) != nil {
			return ErrRecoveryRequired
		}
		return sample(ctx, false)
	}
	w.revalidate = func(ctx context.Context) error {
		if sample(ctx, false) != nil {
			return ErrRecoveryRequired
		}
		before := clock().Round(0)
		if before.IsZero() || !w.forwardAllowed(ctx) {
			return ErrRecoveryRequired
		}
		reply, err := probe(ctx, helper.pid)
		after := clock().Round(0)
		if err != nil || upgradeReviewExpired(ctx) || !reply.Snapshot.PreflightPassed() || !validStoppedProbe(reply, before, after, g.BootID, e.Installed.Config.Installer.DataDir) {
			return ErrRecoveryRequired
		}
		if g.ResourceEnvelope == nil {
			if !w.forwardAllowed(ctx) {
				return ErrRecoveryRequired
			}
			observed, err := generation(ctx, helper.pid)
			if err != nil || upgradeReviewExpired(ctx) || !observed.Valid() || observed.SHA256 != g.SHA256() {
				return ErrRecoveryRequired
			}
		} else {
			// A stopped node cannot supply the running envelope. Compare the
			// original stack between two readings of the same stopped units
			// and resource hierarchy before proceeding to helper shutdown.
			if sample(ctx, false) != nil || !w.forwardAllowed(ctx) {
				return ErrRecoveryRequired
			}
			observed, err := stack(ctx, helper.pid)
			if err != nil || upgradeReviewExpired(ctx) || !observed.Valid() || observed.SHA256 != expectedStack || sample(ctx, false) != nil {
				return ErrRecoveryRequired
			}
		}
		// The node-account child deliberately returns only liveness fields.
		// Re-observe the pinned installer inputs independently as the operator.
		start := clock().Round(0)
		if start.Before(after) || !w.forwardAllowed(ctx) {
			return ErrRecoveryRequired
		}
		current, err := host(ctx, e.Installed.Config.Installer)
		finish := clock().Round(0)
		if err != nil || upgradeReviewExpired(ctx) || current.ObservedAt.Before(start) ||
			installer.CompareDataIdentity(e.Host.DataIdentity(), current.DataIdentity()) != "" ||
			checkUpgradeHost(e.Installed, current, g, e.CertificateExpires, finish) != nil {
			return ErrRecoveryRequired
		}
		return sample(ctx, false)
	}
	return w, nil
}
