package serviceinstall

import (
	"context"
	"crypto/sha256"
	"sync/atomic"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// The installer accepts one dedicated connection from the operator. Supply
// the peer pin and independent local observation sources outside the plan.
// This type carries no control-plane session or operator credentials.
type installedOperator struct {
	localStages *stageObserver
	trust       string
	source      restoredFleetSource
	enrolled    [32]byte
	listener    UpgradeListener
	witness     rollbackWitnessArchive
	observer    func(context.Context) (modernRestartObserver, error)
	load        func(context.Context) (rollbackWitnessEvidence, error)
	used        atomic.Bool
}

func (o *installedOperator) available() bool {
	if o == nil || o.used.Load() {
		return false
	}
	_, err := o.listener.config(upgradegrant.OperatorALPN)
	return err == nil
}

func (o *installedOperator) separate(enrolled [32]byte) bool {
	return o.available() && enrolled != ([32]byte{}) && enrolled != o.listener.Peer &&
		enrolled != sha256.Sum256(o.listener.Identity.Certificate[0])
}

func (o *installedOperator) arm(ctx context.Context, r upgradegrant.CoordinationRegistration) (*upgradegrant.OperatorAttempt, error) {
	if !o.available() || upgradeReviewExpired(ctx) || !r.Valid() || !o.used.CompareAndSwap(false, true) {
		return nil, ErrRecoveryRequired
	}
	stream, err := o.listener.AcceptInstaller(ctx)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	attempt, err := upgradegrant.ArmOperator(ctx, stream, r)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	return attempt, nil
}

func (o *installedOperator) forward(ctx context.Context, r upgradegrant.HeartbeatRegistration) (func(context.Context) (upgradegrant.HeartbeatConfirmation, error), error) {
	if !r.Valid() || !time.Now().Before(r.Expires) || time.Now().Before(r.Intent) {
		return nil, ErrRecoveryRequired
	}
	a, err := o.arm(ctx, upgradegrant.CoordinationRegistration{Forward: &r})
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	return func(step context.Context) (upgradegrant.HeartbeatConfirmation, error) {
		result, err := a.Confirm(step, "")
		if err != nil || result.Forward == nil {
			return upgradegrant.HeartbeatConfirmation{}, ErrRecoveryRequired
		}
		return *result.Forward, nil
	}, nil
}

func (o *installedOperator) rollback(ctx context.Context, r upgradegrant.RollbackHeartbeatRegistration) (modernRestartReview, error) {
	var zero modernRestartReview
	if !o.available() || o.observer == nil || o.load == nil || upgradeReviewExpired(ctx) || !r.Valid() || !time.Now().Before(r.Expires) || time.Now().Before(r.RollbackIntent) {
		return zero, ErrRecoveryRequired
	}
	load := o.load
	// Compare the independent observer's stopped pins before arming.
	observer, err := o.observer(ctx)
	if err != nil || observer.registration != r || observer.operator == nil || observer.retain == nil {
		return zero, ErrRecoveryRequired
	}
	a, err := o.arm(ctx, upgradegrant.CoordinationRegistration{Rollback: &r})
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	return modernRestartReview{observer: observer, load: load, confirm: func(step context.Context, invocation string) (upgradegrant.RollbackHeartbeatConfirmation, error) {
		result, err := a.Confirm(step, invocation)
		if err != nil || result.Rollback == nil {
			return upgradegrant.RollbackHeartbeatConfirmation{}, ErrRecoveryRequired
		}
		return *result.Rollback, nil
	}}, nil
}
