package serviceinstall

import (
	"context"
	"os"
	"reflect"
)

// The installed caller owns the original stopped agent descriptors from
// admission closure through the final pre-start check, including rollback.
type stoppedAgent struct {
	identity *upgradeReportMarker
	lock     *upgradeAgentLock
}

func (a *stoppedAgent) close() {
	if a.lock != nil && a.lock.held != nil {
		a.lock.close()
	}
	if a.identity != nil {
		a.identity.close()
	}
}

func (a *stoppedAgent) intact() bool {
	return a.identity != nil && a.lock.matches(a.identity.state)
}

func (h *freezeHandoff) closeAdmission(ctx context.Context, roots *upgradeServiceRoots, before *upgradeJournalSnapshot, proof upgradeHistoricalProof, plan upgradeJournalPlan, helper upgradeHelperProcess, in upgradeCompletionInput, control *upgradeFreezerControl, timer *upgradeReviewClock, observe func(context.Context) (stoppedUpgradeUnits, error), closed *freezePrefix, agent *stoppedAgent) (stoppedUpgradeUnits, error) {
	prepared, err := h.prepareAdmission(ctx, roots, before, proof, plan, helper, in, control, timer, observe, agent)
	if err != nil {
		return stoppedUpgradeUnits{}, ErrRecoveryRequired
	}
	result, err := prepared.stop.run(ctx, proof, helper)
	return prepared.finish(result, err, closed)
}

// This handoff borrows the caller's original locks for one synchronous run.
// Keep the command, clock and durable append fixed at construction.
type preparedAdmission struct {
	stop     admissionStop
	pins     upgradeStartPins
	agent    *stoppedAgent
	captured *freezePrefix
}

func (h *freezeHandoff) prepareAdmission(ctx context.Context, roots *upgradeServiceRoots, before *upgradeJournalSnapshot, proof upgradeHistoricalProof, plan upgradeJournalPlan, helper upgradeHelperProcess, in upgradeCompletionInput, control *upgradeFreezerControl, timer *upgradeReviewClock, observe func(context.Context) (stoppedUpgradeUnits, error), agent *stoppedAgent) (*preparedAdmission, error) {
	data := roots.data
	staged, err := stagedAdmission(data, before, proof, plan)
	if err != nil || h.checkStaged(ctx, in, proof, plan, helper, roots, staged) != nil {
		return nil, ErrRecoveryRequired
	}
	pins, err := startHealthPins(ctx, data, proof, plan, h.nodeConfig, h.nodeCA, h.certificate)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	if agent == nil || agent.identity != nil || agent.lock != nil {
		return nil, ErrRecoveryRequired
	}
	prepared := &preparedAdmission{pins: pins, agent: agent}
	recording := false
	check := func(step context.Context) error {
		frozen, e := control.observe(step, false)
		if e != nil || frozen || !in.stage.intact() {
			return refuseAdmission(step, "child-stop-control")
		}
		if !recording {
			current, e := stagedAdmission(data, before, proof, plan)
			if e != nil || !reflect.DeepEqual(current, staged) {
				return refuseAdmission(step, "child-stop-staged")
			}
		}
		if identity := agent.identity; identity != nil {
			fresh, e := lockedReopenIdentity(step, data, pins, agent.lock)
			if e != nil {
				return refuseAdmission(step, "child-stop-reopen")
			}
			defer fresh.close()
			if fresh.stateStamp != identity.stateStamp || fresh.fileStamp != identity.fileStamp {
				return refuseAdmission(step, "child-stop-stamps")
			}
		}
		if timer.sample().IsZero() {
			return refuseAdmission(step, "child-stop-timer")
		}
		if err := timer.check(step, plan.Authorization.Payload.ExpiresAt, proof.CertificateExpires); err != nil {
			refuseAdmission(step, "child-stop-timer")
			return err
		}
		return nil
	}
	prepared.stop = admissionStop{
		before: func(step context.Context) (runningUpgradeUnits, error) {
			return observeRunningUpgrade(step, proof.Installed, helper.digest)
		},
		clock: nodeHealthUsec, check: check, after: observe,
		stop: func(step context.Context) error {
			return runUpgradeUnitJob(step, "stop", nodeUnitName)
		},
		record: func(step context.Context, stable func(context.Context) error) error {
			var e error
			agent.identity, agent.lock, e = pinReopenIdentity(step, data, pins)
			if e != nil || stable(step) != nil {
				return refuseAdmission(step, "child-stop-identity")
			}
			identity, lock := agent.identity, agent.lock
			recording = true
			advanced, e := recordAdmissionClosed(step, in.stage, staged, proof, plan, stable, lock.syncAdmission(identity.state, (*os.File).Sync))
			if e != nil {
				return refuseAdmission(step, "child-stop-append")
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
			prepared.captured = prefix
			return nil
		},
	}
	return prepared, nil
}

func (p *preparedAdmission) finish(result stoppedUpgradeUnits, err error, closed *freezePrefix) (stoppedUpgradeUnits, error) {
	// stop.run repeats the service and identity checks after record returns.
	// Keep cooperating clients excluded through that final observation.
	if err != nil || p == nil || p.captured == nil || p.agent == nil || !p.agent.intact() || closed == nil {
		return stoppedUpgradeUnits{}, ErrRecoveryRequired
	}
	*closed = *p.captured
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
