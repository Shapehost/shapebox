//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01interrupt && ins01crash && !ins01rollback && !ins01fleet

package serviceinstall

import (
	"context"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// INS01Recovery requires separate operator decisions for the interruption,
// the occupied attempt and the actual restored heartbeat. Observe schedules
// process measurements around the node's own generation checks.
type INS01Recovery struct {
	Authorize func(context.Context, INS01Interrupted) error
	Arm       INS01CrashHeartbeat
	Observe   func(context.Context, upgradegrant.RollbackHeartbeatRegistration, bool) error
}

func INS01CrashAtSwap(ctx context.Context, in INS01LaunchInput, approved func(string) bool, recovery INS01Recovery) (INS01Interrupted, INS01Recovered, string) {
	var zero INS01Recovered
	if recovery.Authorize == nil || recovery.Arm == nil || recovery.Observe == nil || approved == nil || upgradeReviewExpired(ctx) {
		return INS01Interrupted{}, zero, "crash-request"
	}
	var result INS01Recovered
	finish := func(parent context.Context, trial *ins01SwappedTrial, session *ins01LaunchSession, lost <-chan struct{}) string {
		d := session.timeline.draft
		if d == nil || !time.Now().Before(d.scope.until) || !approved(d.reviewed) {
			return "crash-window"
		}
		step, stop := context.WithDeadline(parent, d.scope.until)
		defer stop()
		why := "crash-recheck"
		authorize := func(c context.Context, v INS01Interrupted) error {
			why = "crash-approval"
			if v != trial.observation || !approved(v.Plan) || recovery.Authorize(c, v) != nil || !approved(v.Plan) || upgradeReviewExpired(c) {
				return ErrRecoveryRequired
			}
			why = "crash-files"
			return nil
		}
		restart := func(c context.Context, r *ins01CrashRestore) error {
			services := &ins01CrashServices{Prepare: r.prepareHeartbeat(d, recovery.Arm), Wait: recovery.Observe}
			if services.start(c, r) != nil {
				why = services.Why
				return ErrRecoveryRequired
			}
			result, why = services.settle(c, r)
			if why != "" || !result.valid() || result.Plan != d.reviewed || result.Generation == d.scope.generation || result.LastStage != services.Registration.RollbackIntentSHA256 {
				return ErrRecoveryRequired
			}
			return nil
		}
		if trial.recoverCrash(step, session, lost, authorize, restart) != nil || upgradeReviewExpired(step) {
			if why == "" {
				return "crash-release"
			}
			return why
		}
		return ""
	}
	v, why := ins01InterruptAfterSwap(ctx, in, approved, ins01StopTestInstaller, finish)
	if why != "" {
		return INS01Interrupted{}, zero, why
	}
	if !result.valid() || result.Plan != v.Plan || result.LastStage == v.LastStage || result.Generation == v.Generation {
		return INS01Interrupted{}, zero, "crash-result"
	}
	return v, result, ""
}
