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
type installedRollbackListener struct{ *upgradegrant.RollbackChannel }

func (l installedRollbackListener) Accept(ctx context.Context) (modernPeer, int, error) {
	return l.RollbackChannel.Accept(ctx)
}

// Enter only from startRestoredHelper in the active locked writer. A
// completed rollback still cannot supply a forward upgrade terminal.
func (m installedModernRollback) restart(ctx context.Context, r *restoredSwap, in upgradeCompletionInput, proof upgradeHistoricalProof, plan upgradeJournalPlan, pins upgradeStartPins, agent *stoppedAgent, helper stoppedUpgradeUnits, generation string, locked, stable func(context.Context) error) error {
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
		source: m.source, agent: identity.stateStamp, helper: helper, prepare: m.prepare, protected: stable,
		reader: nodeHealthReader{readNodeHealthJournal, nodeHealthUsec},
		live:   runningReportReview{observeRunningUpgrade, runningHelperGeneration},
		stopped: func(step context.Context) error {
			current, err := observeStoppedUpgrade(step, helper.process.digest, proof.Installed)
			if err != nil || !helper.sameStoppedStart(current, proof.Host.MemoryTotalBytes) || locked(step) != nil {
				return ErrRecoveryRequired
			}
			device, inode, err := runningUpgradeCgroup()
			if err != nil || dev != device || ino != inode {
				return ErrRecoveryRequired
			}
			return nil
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
		start: func(step context.Context) error { return runSystemctl(step, "start", nodeUnitName) },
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
