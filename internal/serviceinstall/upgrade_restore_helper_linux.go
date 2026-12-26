package serviceinstall

import (
	"context"
	"encoding/json"
	"time"
)

// Only the active rollback writer may dispatch after restoring and
// reloading the source files. Keep the node stopped throughout stage 1.
// The boolean distinguishes a verified start from a failed start when
// the following evidence publication is uncertain.
func startRestoredHelper(ctx context.Context, proof upgradeHistoricalProof, plan upgradeJournalPlan, original upgradeHelperProcess, stopped rollbackUnits, dispatch helperDispatch, health helperHealthReview, check func(context.Context) error, release func(context.Context, uint64) error) (stoppedUpgradeUnits, string, bool, error) {
	var zero stoppedUpgradeUnits
	envelope := proof.Generation.ResourceEnvelope != nil
	// The caller authenticates the source protocol before dispatch.
	// Only a legacy source can omit both hooks, and it has no envelope.
	if (dispatch.boundary == nil) != (release == nil) || envelope && release == nil {
		return zero, "", false, ErrRecoveryRequired
	}
	if upgradeReviewExpired(ctx) || check == nil || dispatch.observe == nil || health.observe == nil || health.clock == nil || health.cgroup == nil || (!envelope && health.generation == nil) || (envelope && (health.stack.probe == nil || health.stack.continuity == nil)) || !original.pinned() || original.digest != proof.Generation.HelperSHA256 || original.digest != proof.Installed.Agent.SHA256 || envelope != proof.Installed.Config.ResourceEnvelope || stopped.bootID != proof.Generation.BootID {
		return zero, "", false, ErrRecoveryRequired
	}
	auth, err := json.Marshal(plan.Authorization)
	if err != nil || plan.Version != 1 || validateUpgradePlanAuthority(plan.Binding, auth, proof.upgradePlanEvidence, proof.IntentTime) != nil || proof.Compat.Record.HelperStartWritesState {
		return zero, "", false, ErrRecoveryRequired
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
		return zero, "", false, ErrRecoveryRequired
	}
	sample := health.observe
	health.observe = func(step context.Context, digest string, p Plan) (stoppedUpgradeUnits, error) {
		live, e := sample(step, digest, p)
		if e != nil || !before.unchangedPeers(live) {
			return zero, ErrRecoveryRequired
		}
		return live, nil
	}
	helper, generation, err := health.verifyRestored(ctx, proof, plan, original, from, check)
	if err != nil {
		return zero, "", false, ErrRecoveryRequired
	}
	if release == nil {
		return helper, generation, true, nil
	}
	// Release the observed dispatch boundary only after the restored
	// invocation passed Stage 1 under the original writer's protection.
	if !helper.helper.validInvocation() || helper.helper.started < from {
		return zero, "", false, ErrRecoveryRequired
	}
	if upgradeReviewExpired(ctx) {
		return zero, "", true, ErrRecoveryRequired
	}
	now, err := health.clock()
	if err != nil || now < helper.helper.changed || now-from >= helperBudgetUsec || upgradeReviewExpired(ctx) {
		return zero, "", true, ErrRecoveryRequired
	}
	step, cancel := context.WithTimeout(ctx, time.Duration(helperBudgetUsec-(now-from))*time.Microsecond)
	defer cancel()
	if upgradeReviewExpired(step) || check(step) != nil || upgradeReviewExpired(step) {
		return zero, "", true, ErrRecoveryRequired
	}
	end, err := health.clock()
	if err != nil || end < now || end-from >= helperBudgetUsec {
		return zero, "", true, ErrRecoveryRequired
	}
	// A successful release is visible to independent observers. Do not
	// reinterpret it as a failed dispatch after publication.
	if upgradeReviewExpired(step) || release(step, from) != nil {
		return zero, "", true, ErrRecoveryRequired
	}
	return helper, generation, true, nil
}
