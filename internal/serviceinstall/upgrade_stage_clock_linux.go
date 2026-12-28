package serviceinstall

import (
	"context"
	"reflect"
	"time"
)

// The supervisor samples the same host clock while it independently checks
// the named boundary. Only intent confirmation returns an earlier instant,
// which must be the exact reservation made against the published plan.
func (in upgradeCompletionInput) stageTime(ctx context.Context, name string, floor time.Time, stable func(context.Context) error) (time.Time, error) {
	if in.stageClock == nil {
		return time.Time{}, ErrRecoveryRequired
	}
	return sampleStageTime(ctx, in.stageClock.sample, name, floor, stable)
}

func sampleStageTime(ctx context.Context, clock upgradeStageClock, name string, floor time.Time, stable func(context.Context) error) (time.Time, error) {
	if clock == nil || stable == nil || upgradeReviewExpired(ctx) || stable(ctx) != nil || upgradeReviewExpired(ctx) {
		return time.Time{}, ErrRecoveryRequired
	}
	start := time.Now().UTC()
	at, err := clock(ctx, name)
	end := time.Now().UTC()
	if err != nil || at.IsZero() || at.Location() != time.UTC || at.Before(floor) || at.After(end) || end.Before(start) || upgradeReviewExpired(ctx) {
		return time.Time{}, ErrRecoveryRequired
	}
	if name == "intent" {
		if !at.Equal(floor) || at.After(start) {
			return time.Time{}, ErrRecoveryRequired
		}
	} else if at.Before(start) {
		return time.Time{}, ErrRecoveryRequired
	}
	if stable(ctx) != nil || upgradeReviewExpired(ctx) || at.After(time.Now()) {
		return time.Time{}, ErrRecoveryRequired
	}
	return at, nil
}

// Keep the writer's locked snapshot and service observations across the
// supervisor call. Legacy installations retain their local stage times.
func (in upgradeCompletionInput) recordedTime(ctx context.Context, name string, expected *upgradeJournalSnapshot, stable func(context.Context) error) (time.Time, error) {
	if len(in.prior) == 0 || upgradeReviewExpired(ctx) {
		return time.Time{}, ErrRecoveryRequired
	}
	floor := in.prior[len(in.prior)-1]
	if in.stageClock == nil {
		at := time.Now().UTC()
		if at.Before(floor) {
			return time.Time{}, ErrRecoveryRequired
		}
		return at, nil
	}
	return in.stageTime(ctx, name, floor, func(step context.Context) error {
		if expected == nil || stable == nil || !in.stage.intact() || stable(step) != nil {
			return ErrRecoveryRequired
		}
		current, err := scanUpgradeRecords(in.stage.data)
		if err != nil || !reflect.DeepEqual(current, expected) || !in.stage.intact() {
			return ErrRecoveryRequired
		}
		return nil
	})
}
