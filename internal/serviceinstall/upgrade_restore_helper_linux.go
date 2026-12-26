package serviceinstall

import (
	"context"
	"encoding/json"
)

// Only the active rollback writer may dispatch after restoring and
// reloading the source files. Keep the node stopped throughout stage 1.
func startRestoredHelper(ctx context.Context, proof upgradeHistoricalProof, plan upgradeJournalPlan, original upgradeHelperProcess, stopped rollbackUnits, dispatch helperDispatch, health helperHealthReview, check func(context.Context) error) (stoppedUpgradeUnits, string, error) {
	var zero stoppedUpgradeUnits
	envelope := proof.Generation.ResourceEnvelope != nil
	if upgradeReviewExpired(ctx) || check == nil || dispatch.observe == nil || health.observe == nil || health.clock == nil || health.cgroup == nil || (!envelope && health.generation == nil) || (envelope && (health.stack.probe == nil || health.stack.continuity == nil)) || !original.pinned() || original.digest != proof.Generation.HelperSHA256 || original.digest != proof.Installed.Agent.SHA256 || envelope != proof.Installed.Config.ResourceEnvelope || stopped.bootID != proof.Generation.BootID {
		return zero, "", ErrRecoveryRequired
	}
	auth, err := json.Marshal(plan.Authorization)
	if err != nil || plan.Version != 1 || validateUpgradePlanAuthority(plan.Binding, auth, proof.upgradePlanEvidence, proof.IntentTime) != nil || proof.Compat.Record.HelperStartWritesState {
		return zero, "", ErrRecoveryRequired
	}
	observe := dispatch.observe
	dispatch.observe = func(step context.Context, p Plan) (rollbackUnits, error) {
		now, err := observe(step, p)
		if err != nil || now != stopped || check(step) != nil {
			return rollbackUnits{}, ErrRecoveryRequired
		}
		return now, nil
	}
	// The journal stays at rollback_intent. Check the original authority
	// after systemctl returns instead of appending a forward stage.
	dispatch.record = check
	before, from, err := dispatch.run(ctx, proof.Installed, proof.Generation.BootID)
	if err != nil {
		return zero, "", ErrRecoveryRequired
	}
	sample := health.observe
	health.observe = func(step context.Context, digest string, p Plan) (stoppedUpgradeUnits, error) {
		live, e := sample(step, digest, p)
		if e != nil || !before.unchangedPeers(live) {
			return zero, ErrRecoveryRequired
		}
		return live, nil
	}
	return health.verifyRestored(ctx, proof, plan, original, from, check)
}
