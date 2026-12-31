package serviceinstall

import (
	"context"
	"maps"
	"os"
	"reflect"
	"time"
)

type restoredSwap struct {
	intentAt      time.Time
	consumed      bool
	nodeAttempted bool
	verified      *restoredHealth
	journal       *upgradeJournalSnapshot
	forms         upgradeFormScan
}

// Enter only from the active writer before a manager reload or helper
// start could be in flight. No journal observation grants a retry.
func restoreStoppedSwap(ctx context.Context, roots *upgradeServiceRoots, files upgradeFormFiles, before upgradeFormScan, in upgradeCompletionInput, proof upgradeHistoricalProof, plan upgradeJournalPlan, authenticated *upgradeJournalSnapshot, stopped rollbackUnits, stable, revalidate func(context.Context) error, manager upgradeSwapReload) (*restoredSwap, error) {
	if roots == nil || in.stage == nil || in.stage.data != roots.data || files.backups != in.backups ||
		files.units != roots.units.pin || files.config != roots.config.pin ||
		authenticated == nil || len(authenticated.attempts) == 0 || stable == nil || revalidate == nil || stopped.bootID != proof.Generation.BootID || upgradeReviewExpired(ctx) || !roots.intact() {
		return nil, ErrRecoveryRequired
	}
	last := authenticated.attempts[len(authenticated.attempts)-1]
	records := authenticated.records[last]
	if len(records) != 7 || records["swap_intent.json"] == "" || activeRollbackPredecessor(proof, len(records)-1) != "swap_intent" {
		return nil, ErrRecoveryRequired
	}
	mixed, review, err := files.rollbackSwapReview(ctx, before, proof, records, in.initial)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	owned := func(step context.Context) error {
		if upgradeReviewExpired(step) || !roots.intact() || !in.stage.intact() || stable(step) != nil {
			return ErrRecoveryRequired
		}
		return nil
	}
	guard := func(step context.Context) error {
		if owned(step) != nil || revalidate(step) != nil {
			return ErrRecoveryRequired
		}
		return review(step)
	}
	held, err := recordRollbackIntent(ctx, in.stage, authenticated, proof, plan, guard, (*os.File).Sync)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	intentAt, err := in.recordedTime(ctx, "rollback_intent", held, guard)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	return restoreAfterIntent(ctx, intentAt, in, roots, files, mixed, proof, held, stopped, owned, revalidate, review, manager)
}

func restoreAfterIntent(ctx context.Context, intentAt time.Time, in upgradeCompletionInput, roots *upgradeServiceRoots, files upgradeFormFiles, mixed upgradeFormScan, proof upgradeHistoricalProof, held *upgradeJournalSnapshot, stopped rollbackUnits, owned, revalidate, review func(context.Context) error, manager upgradeSwapReload) (*restoredSwap, error) {
	if held == nil || len(held.attempts) == 0 {
		return nil, ErrRecoveryRequired
	}
	records := held.records[held.attempts[len(held.attempts)-1]]
	if records["rollback_intent.json"] == "" || records["plan.json"] == "" {
		return nil, ErrRecoveryRequired
	}
	prefix := func(step context.Context) error {
		if owned(step) != nil {
			return ErrRecoveryRequired
		}
		current, e := scanUpgradeRecords(roots.data)
		if e != nil || !reflect.DeepEqual(current, held) {
			return ErrRecoveryRequired
		}
		return nil
	}
	if review(ctx) != nil || prefix(ctx) != nil || revalidate(ctx) != nil {
		return nil, ErrRecoveryRequired
	}
	restored, err := restoreUpgradeFiles(ctx, roots, files, mixed, hash([]byte(records["plan.json"])), prefix, (*os.File).Sync)
	if err != nil || !maps.Equal(restored.files[1], mixed.files[0]) {
		return nil, ErrRecoveryRequired
	}
	confirm := func(step context.Context) error {
		if prefix(step) != nil {
			return ErrRecoveryRequired
		}
		_, _, err := files.confirm(step, restored)
		return err
	}
	result := &restoredSwap{intentAt: intentAt, journal: held, forms: restored}
	failed := func() {
		// A lost reply can leave the manager using either configuration.
		// Re-observe the stopped services without issuing another command.
		// recordFailure checks the journal as its prefix changes.
		check := func(step context.Context) error {
			if owned(step) != nil || revalidate(step) != nil {
				return ErrRecoveryRequired
			}
			current, e := manager.observe(step, proof.Installed)
			if e != nil || current != stopped || owned(step) != nil {
				return ErrRecoveryRequired
			}
			_, _, e = files.confirm(step, restored)
			return e
		}
		// Both a retained failure receipt and an uncertain append require
		// operator recovery. Neither permits a helper start.
		_ = result.recordSourceFailure(ctx, in, proof, check)
	}
	if manager.runWithFailure(ctx, proof.Installed, stopped, confirm, failed) != nil || revalidate(ctx) != nil || confirm(ctx) != nil {
		return nil, ErrRecoveryRequired
	}
	return result, nil
}
