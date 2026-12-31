package serviceinstall

import (
	"context"
	"os"
	"reflect"
	"time"
)

// Called only by the writer that observed the failed generation probe.
// The retained intent must cover the stop as well as file restoration.
func recoverStartedCandidate(ctx context.Context, roots *upgradeServiceRoots, files upgradeFormFiles, swapped upgradeFormScan, in upgradeCompletionInput, proof upgradeHistoricalProof, plan upgradeJournalPlan, started *upgradeJournalSnapshot, previous stoppedGroupSample, candidate stoppedUpgradeUnits, inode uint64, h helperStop, revalidate func(context.Context) error, manager upgradeSwapReload, resources func(context.Context, *upgradeJournalSnapshot, stoppedUpgradeUnits, uint64, uint64) error) (*restoredSwap, stoppedGroupSample, error) {
	var zero stoppedGroupSample
	if upgradeReviewExpired(ctx) || roots == nil || in.stage == nil || in.stage.data != roots.data || files.backups != in.backups || files.units != roots.units.pin || files.config != roots.config.pin || started == nil || len(started.attempts) == 0 || h.check == nil || revalidate == nil || !roots.intact() || !in.stage.intact() {
		return nil, zero, ErrRecoveryRequired
	}
	records := started.records[started.attempts[len(started.attempts)-1]]
	if len(records) != 9 || records["helper_started.json"] == "" || activeRollbackPredecessor(proof, len(records)-1) != "helper_started" {
		return nil, zero, ErrRecoveryRequired
	}
	installed, ok := upgradedPlan(proof.Installed, proof.Manifest)
	if !ok || candidate.bootID != proof.Generation.BootID || inode == proof.Generation.CgroupInode || candidate.process.executable.Size != plan.Binding.TargetAgentSize || installed.Agent.SHA256 != plan.Binding.TargetAgentSHA256 {
		return nil, zero, ErrRecoveryRequired
	}
	mixed, review, err := files.rollbackSwapReview(ctx, swapped, proof, records, in.initial)
	if err != nil || !reflect.DeepEqual(mixed, swapped) {
		return nil, zero, ErrRecoveryRequired
	}
	check := h.check
	owned := func(step context.Context) error {
		if upgradeReviewExpired(step) || !roots.intact() || !in.stage.intact() {
			return ErrRecoveryRequired
		}
		return check(step)
	}
	h.check = func(step context.Context) error {
		if owned(step) != nil {
			return ErrRecoveryRequired
		}
		return review(step)
	}
	expected := started
	envelope := proof.Generation.ResourceEnvelope != nil
	if envelope != installed.Config.ResourceEnvelope || envelope != (resources != nil) || h.before == nil {
		return nil, zero, ErrRecoveryRequired
	}
	if envelope {
		before := h.before
		h.before = func(step context.Context) (stoppedUpgradeUnits, error) {
			live, err := before(step)
			if err != nil || !live.sameStoppedStart(candidate, proof.Host.MemoryTotalBytes) || resources(step, expected, live, proof.Generation.CgroupDevice, inode) != nil || upgradeReviewExpired(step) {
				return stoppedUpgradeUnits{}, ErrRecoveryRequired
			}
			return live, nil
		}
	}
	var intentAt time.Time
	var held *upgradeJournalSnapshot
	intent := func(step context.Context, stable func(context.Context) error) (func(context.Context) error, error) {
		updated, _, e := appendCheckedJournal(step, in.stage, started, proof, plan, 8, true, func(current context.Context, snapshot *upgradeJournalSnapshot) error {
			expected = snapshot
			if revalidate(current) != nil {
				return ErrRecoveryRequired
			}
			return stable(current)
		}, (*os.File).Sync, nil)
		if e != nil || updated == nil {
			return nil, ErrRecoveryRequired
		}
		expected = updated
		intentAt, e = in.recordedTime(step, "rollback_intent", updated, func(current context.Context) error {
			if revalidate(current) != nil {
				return ErrRecoveryRequired
			}
			return stable(current)
		})
		if e != nil {
			return nil, ErrRecoveryRequired
		}
		held = updated
		return func(current context.Context) error {
			live, e := scanUpgradeRecords(roots.data)
			if e != nil || !reflect.DeepEqual(live, held) || upgradeReviewExpired(current) {
				return ErrRecoveryRequired
			}
			return nil
		}, nil
	}
	stopped, err := stopUpgradeCandidate(ctx, installed, candidate, previous, proof.Host.MemoryTotalBytes, inode, h, intent)
	if err != nil {
		return nil, zero, ErrRecoveryRequired
	}
	stillStopped := func(step context.Context) error {
		if owned(step) != nil {
			return ErrRecoveryRequired
		}
		live, e := h.after(step)
		if e != nil || live != stopped {
			return ErrRecoveryRequired
		}
		return nil
	}
	restored, err := restoreAfterIntent(ctx, intentAt, in, roots, files, mixed, proof, held, stopped.units, stillStopped, revalidate, review, manager)
	if err != nil {
		return nil, zero, ErrRecoveryRequired
	}
	return restored, stopped, nil
}
