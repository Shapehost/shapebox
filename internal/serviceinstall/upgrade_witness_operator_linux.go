package serviceinstall

import (
	"context"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// The supervisor supplies independent restored-source pins and a reader for
// the operator's committed confirmation. The installer never selects the
// archive path or supplies proposed heartbeat values to either callback.
func newInstalledOperator(ctx context.Context, channels witnessChannels, input installedObservationInput, intact func(context.Context) error) (*installedOperator, error) {
	if upgradeReviewExpired(ctx) || input.catalog.NodeID != channels.node || input.enrolled != channels.enrolled {
		return nil, ErrRecoveryRequired
	}
	pinned, err := input.pin(channels.plan)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	// Freeze endpoint trust before invoking externally supplied guards.
	var source restoredFleetSource
	op, err := bindWitnessOperator(ctx, channels, func(step context.Context) (modernRestartObserver, error) {
		return pinned.observe(step, source)
	})
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	// Obtain a fresh sample here. A sample from the supervisor cannot
	// substitute for this process checking the original lease holder.
	e := pinned.stages.evidence
	if e.Installed.Config.Runtime == nil || ValidatePlan(e.Installed) != nil || intact == nil || intact(ctx) != nil || pinned.protected(ctx) != nil {
		return nil, ErrRecoveryRequired
	}
	lease, err := hostruntime.PinFleetHandoff(e.Installed.Config.Runtime.Capacity)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	source, err = captureRestoredFleetSource(ctx, e.Installed, channels.plan, e.Generation.SHA256(), runningReportReview{observeRunningUpgrade, runningHelperGeneration}, func(step context.Context, process upgradeHelperProcess) bool {
		return process.holdsFleet(step, lease.HeldBy)
	}, nodeHealthUsec)
	if lease.Close() != nil || err != nil || upgradeReviewExpired(ctx) || pinned.protected(ctx) != nil {
		return nil, ErrRecoveryRequired
	}
	live := func(c context.Context) bool {
		return !upgradeReviewExpired(ctx) && !upgradeReviewExpired(c) && pinned.roots.intact() && pinned.protected(c) == nil
	}
	if pinned.stages.sourceReady(ctx, source, func(step context.Context) error { return pinned.stages.bindSource(step, source, pinned.trust, live) }) != nil {
		return nil, ErrRecoveryRequired
	}
	op.localStages, op.source, op.trust = pinned.stages, source, pinned.trust
	return op, nil
}

// Bind only an independently prepared observer to archive and operator readers.
func bindWitnessOperator(ctx context.Context, channels witnessChannels, await func(context.Context) (modernRestartObserver, error)) (*installedOperator, error) {
	archive, bind, err := channels.prepare(ctx)
	if err != nil || await == nil {
		return nil, ErrRecoveryRequired
	}
	listener := channels.listener
	cfg, err := listener.config(upgradegrant.OperatorALPN)
	if err != nil || upgradeReviewExpired(ctx) {
		return nil, ErrRecoveryRequired
	}
	listener.Identity, listener.Roots = cfg.Certificates[0], cfg.ClientCAs
	op := &installedOperator{enrolled: channels.enrolled, listener: listener, witness: archive, load: archive.load}
	op.observer = func(step context.Context) (modernRestartObserver, error) {
		var zero modernRestartObserver
		if upgradeReviewExpired(step) || !archive.ready(step) {
			return zero, ErrRecoveryRequired
		}
		o, err := await(step)
		r := o.registration
		if err != nil || upgradeReviewExpired(step) || o.operator != nil || o.retain != nil ||
			!r.Valid() || r.Node != archive.node || r.Binding.PlanSHA256 != archive.plan ||
			!op.separate(r.Certificate) || !archive.ready(step) {
			return zero, ErrRecoveryRequired
		}
		confirmation, err := bind(r)
		if err != nil || upgradeReviewExpired(step) {
			return zero, ErrRecoveryRequired
		}
		// Check the stopped source before arming. Dispatch takes its own
		// fresh baseline after the operator accepts the registration.
		o.reader = nodeHealthReader{readNodeHealthJournal, nodeHealthUsec}
		o.live = runningReportReview{observeRunningUpgrade, runningHelperGeneration}
		sample, err := o.beginSampling(step)
		if err != nil {
			return zero, ErrRecoveryRequired
		}
		proof := sample.evidence.proof
		stopped, err := observeStoppedUpgrade(step, sample.helper.process.digest, proof.Installed)
		if err != nil || !sample.helper.sameStoppedStart(stopped, proof.Host.MemoryTotalBytes) || upgradeReviewExpired(step) {
			return zero, ErrRecoveryRequired
		}
		dev, ino, err := runningUpgradeCgroup()
		if err != nil || dev != proof.Generation.CgroupDevice {
			return zero, ErrRecoveryRequired
		}
		restored, err := expectedUpgradeGeneration(sample.plan, proof, true, ino)
		if err != nil || !restored.ValidQualificationGeneration() || restored.SHA256() != r.Generation || !archive.ready(step) ||
			!sample.intact(step) || !time.Now().Before(r.Expires) || upgradeReviewExpired(step) {
			return zero, ErrRecoveryRequired
		}
		o = sample.modernRestartObserver
		o.operator, o.retain = confirmation, archive.retain
		return o, nil
	}
	return op, nil
}

// Check the locked, authenticated node and plan before allowing shutdown.
// The independent registration does not exist until rollback is selected.
func (o *installedOperator) rollbackReady(ctx context.Context, node, plan string, enrolled [32]byte) bool {
	return o != nil && enrolled != ([32]byte{}) && o.enrolled == enrolled && o.observer != nil && o.load != nil && o.witness.node == node &&
		o.witness.plan == plan && o.available() && o.witness.ready(ctx)
}
