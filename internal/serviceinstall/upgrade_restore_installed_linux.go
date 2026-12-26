package serviceinstall

import (
	"context"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

type installedModernRollback struct {
	source  modernNodeSource
	issuer  upgradeIssuerHead
	prepare prepareModernRestart
}

// Require an issuer entry for this attempt in addition to the consumed
// history, as in rollbackRegistration. The locked reviewer authenticates
// the head and the source before the handoff.
func (m installedModernRollback) configured(e upgradePlanEvidence) bool {
	return m.prepare != nil && m.issuer.Count > len(e.Consumed) && m.issuer.Count <= 1024 && validHash(m.issuer.SHA256)
}

func (m installedModernRollback) eligible(pins upgradeHistoryPins, e upgradePlanEvidence, plan upgradeJournalPlan) bool {
	return m.configured(e) && m.source.eligible(pins, e, plan)
}

func rollbackSelectorClear(read func() (*upgradegrant.RollbackSelector, error)) bool {
	if read == nil {
		return false
	}
	selector, err := read()
	return err == nil && selector == nil
}

// Check the same source with the writer's actual intent time. An absent
// modern handoff is valid only for a verified legacy installation.
func (m installedModernRollback) ready(pins upgradeHistoryPins, proof upgradeHistoricalProof, plan upgradeJournalPlan, read func() (*upgradegrant.RollbackSelector, error)) bool {
	if pins.sourceWithoutCompat {
		return m.source == (modernNodeSource{}) && m.issuer == (upgradeIssuerHead{}) && m.prepare == nil
	}
	return !proof.IntentTime.IsZero() && m.configured(proof.upgradePlanEvidence) &&
		m.source.matches(pins, proof, plan) && rollbackSelectorClear(read)
}

type installedRollbackListener struct{ *upgradegrant.RollbackChannel }

func (l installedRollbackListener) Accept(ctx context.Context) (modernPeer, int, error) {
	return l.RollbackChannel.Accept(ctx)
}

// Keep the writer's original restored-helper review through registration
// and selector publication. Each can block after Stage 1. The installer
// still owns the agent lock here, so an uncertain sample must stop dispatch.
func (h helperHealthReview) recheckStoppedRestore(ctx context.Context, proof upgradeHistoricalProof, helper stoppedUpgradeUnits, dev, ino uint64, locked func(context.Context) error) error {
	envelope := proof.Generation.ResourceEnvelope != nil
	if h.observe == nil || h.cgroup == nil || locked == nil || dev != proof.Generation.CgroupDevice || ino == 0 || ino == proof.Generation.CgroupInode ||
		envelope != proof.Installed.Config.ResourceEnvelope || envelope && h.stack.continuity == nil {
		return ErrRecoveryRequired
	}
	sample := func() bool {
		if upgradeReviewExpired(ctx) || locked(ctx) != nil || upgradeReviewExpired(ctx) {
			return false
		}
		current, err := h.observe(ctx, helper.process.digest, proof.Installed)
		if err != nil || !helper.sameStoppedStart(current, proof.Host.MemoryTotalBytes) || upgradeReviewExpired(ctx) {
			return false
		}
		device, inode, err := h.cgroup()
		return err == nil && device == dev && inode == ino && !upgradeReviewExpired(ctx) && locked(ctx) == nil && !upgradeReviewExpired(ctx)
	}
	if !sample() || envelope && (h.stack.continuity(ctx, helper, dev, ino) != nil || !sample()) {
		return ErrRecoveryRequired
	}
	return nil
}

// Enter only from startRestoredHelper in the active locked writer. A
// completed rollback still cannot supply a forward upgrade terminal.
func (m installedModernRollback) restart(ctx context.Context, r *restoredSwap, in upgradeCompletionInput, proof upgradeHistoricalProof, plan upgradeJournalPlan, pins upgradeStartPins, agent *stoppedAgent, helper stoppedUpgradeUnits, generation string, health helperHealthReview, locked, stable func(context.Context) error) error {
	if m.prepare == nil || locked == nil || stable == nil || upgradeReviewExpired(ctx) || locked(ctx) != nil {
		return ErrRecoveryRequired
	}
	dev, ino, err := runningUpgradeCgroup()
	if err != nil || dev != proof.Generation.CgroupDevice {
		return ErrRecoveryRequired
	}
	reg, err := r.rollbackRegistration(ctx, in, proof, plan, pins, agent, m.source, m.issuer, ino, generation, locked)
	if err != nil {
		return ErrRecoveryRequired
	}
	identity := agent.identity
	dispatch := modernRestartDispatch{
		hierarchy: health.stack.hierarchy,
		source:    m.source, agent: identity.stateStamp, helper: helper, prepare: m.prepare, protected: stable,
		reader: nodeHealthReader{readNodeHealthJournal, nodeHealthUsec},
		live:   runningReportReview{observeRunningUpgrade, runningHelperGeneration},
		stopped: func(step context.Context) error {
			return health.recheckStoppedRestore(step, proof, helper, dev, ino, locked)
		},
		identity: func(step context.Context, posted bool) error {
			return checkRestoredIdentity(step, in.stage.data, pins, identity, reg, posted)
		},
		unlock: func(step context.Context) error {
			if locked(step) != nil || !agent.intact() {
				return ErrRecoveryRequired
			}
			return agent.lock.close()
		},
		start: func(step context.Context) error { return runUpgradeUnitJob(step, "start", nodeUnitName) },
		listen: func(step context.Context, reg upgradegrant.RollbackHeartbeatRegistration) (modernListener, error) {
			channel, err := upgradegrant.ListenRollback(step, reg)
			if err != nil {
				return nil, ErrRecoveryRequired
			}
			return installedRollbackListener{channel}, nil
		},
		publish: func(reg upgradegrant.RollbackHeartbeatRegistration) (rollbackSelector, error) {
			return upgradegrant.PublishRollbackSelector(reg)
		},
	}
	return r.dispatchModern(ctx, in, proof, plan, reg, dispatch)
}
