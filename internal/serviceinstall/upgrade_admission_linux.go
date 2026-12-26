package serviceinstall

import (
	"context"
	"os"
	"reflect"
)

func (h *freezeHandoff) closeAdmission(ctx context.Context, roots *upgradeServiceRoots, before *upgradeJournalSnapshot, proof upgradeHistoricalProof, plan upgradeJournalPlan, helper upgradeHelperProcess, in upgradeCompletionInput, control *upgradeFreezerControl, timer *upgradeReviewClock, observe func(context.Context) (stoppedUpgradeUnits, error), closed *freezePrefix) (stoppedUpgradeUnits, error) {
	var zero stoppedUpgradeUnits
	data := roots.data
	staged, err := stagedAdmission(data, before, proof, plan)
	if err != nil || h.checkStaged(ctx, in, proof, plan, helper, roots, staged) != nil {
		return zero, ErrRecoveryRequired
	}
	pins, err := startHealthPins(ctx, data, proof, plan, h.nodeConfig, h.nodeCA, h.certificate)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	var identity *upgradeReportMarker
	var lock *upgradeAgentLock
	defer func() {
		if identity != nil {
			identity.close()
		}
	}()
	var captured *freezePrefix
	recording := false
	check := func(step context.Context) error {
		frozen, e := control.observe(step, false)
		if e != nil || frozen || !in.stage.intact() {
			return ErrRecoveryRequired
		}
		if !recording {
			current, e := stagedAdmission(data, before, proof, plan)
			if e != nil || !reflect.DeepEqual(current, staged) {
				return ErrRecoveryRequired
			}
		}
		if identity != nil {
			fresh, e := lockedReopenIdentity(step, data, pins, lock)
			if e != nil {
				return ErrRecoveryRequired
			}
			defer fresh.close()
			if fresh.stateStamp != identity.stateStamp || fresh.fileStamp != identity.fileStamp {
				return ErrRecoveryRequired
			}
		}
		if timer.sample().IsZero() {
			return ErrRecoveryRequired
		}
		return timer.check(step, plan.Authorization.Payload.ExpiresAt, proof.CertificateExpires)
	}
	stop := admissionStop{
		before: func(step context.Context) (runningUpgradeUnits, error) {
			return observeRunningUpgrade(step, proof.Installed, helper.digest)
		},
		clock: nodeHealthUsec, check: check, after: observe,
		stop: func(step context.Context) error {
			_, e := runBoundedServiceCommand(step, "/usr/bin/systemctl", "stop", nodeUnitName)
			return e
		},
		record: func(step context.Context, stable func(context.Context) error) error {
			var e error
			identity, lock, e = pinReopenIdentity(step, data, pins)
			if e != nil || stable(step) != nil {
				return ErrRecoveryRequired
			}
			recording = true
			advanced, e := recordAdmissionClosed(step, in.stage, staged, proof, plan, stable, lock.syncAdmission(identity.state, (*os.File).Sync))
			if e != nil {
				return ErrRecoveryRequired
			}
			prefix, e := captureFreezePrefix(data, pins.pending.Plan)
			if e != nil || prefix.journal.stamps[identity.state.Name()] != identity.stateStamp {
				return ErrRecoveryRequired
			}
			// Bind the entire stopped inventory to the writer's exact append.
			advanced.stamps[identity.state.Name()] = identity.stateStamp
			stagePath := data.Name() + "/" + terminalStageName
			advanced.stamps[stagePath] = before.stamps[stagePath]
			if !reflect.DeepEqual(advanced, prefix.journal) {
				return ErrRecoveryRequired
			}
			captured = prefix
			return nil
		},
	}
	// stop.run repeats the service and identity checks after record returns.
	// Keep cooperating clients excluded through that final observation.
	result, err := stop.run(ctx, proof, helper)
	if lock != nil && lock.close() != nil {
		return zero, ErrRecoveryRequired
	}
	if err != nil || captured == nil {
		return zero, ErrRecoveryRequired
	}
	*closed = *captured
	return result, nil
}

// Do not proceed to the directory sync if ownership was lost during the
// record sync. Leave any new bytes in place for explicit recovery.
func (lock *upgradeAgentLock) syncAdmission(state *os.File, syncFile func(*os.File) error) func(*os.File) error {
	return func(file *os.File) error {
		if !lock.matches(state) || syncFile(file) != nil || !lock.matches(state) {
			return ErrRecoveryRequired
		}
		return nil
	}
}
