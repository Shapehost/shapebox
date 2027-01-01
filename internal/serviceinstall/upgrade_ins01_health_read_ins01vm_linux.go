//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01rollback

package serviceinstall

import (
	"context"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Only the operator can answer a health lookup. Its final authority
// remains the independently published witness pin, never the health file.
func (v *INS01RollbackVault) WitnessCurrent(ctx context.Context) (string, error) {
	if v.Check(ctx) != nil || v.installed {
		return "", ErrRecoveryRequired
	}
	return v.commitment, nil
}

// Reopen the CLI's actual confirmation under two fresh read-only custody
// challenges. Neither the file nor the CLI identity leaves the operator.
func (v *INS01RollbackVault) OperatorCurrent(ctx context.Context, reader UpgradeEndpoint) (upgradegrant.RollbackHeartbeatConfirmation, error) {
	var zero upgradegrant.RollbackHeartbeatConfirmation
	if v.Check(ctx) != nil || v.installed || reader.Address != "192.0.2.1:17505" || reader.ServerName != "ins01-5.test" {
		return zero, ErrRecoveryRequired
	}
	c := OperatorPinClient{Node: v.reg.Node, Plan: v.reg.Binding.PlanSHA256, Open: reader.OpenCustody}
	a := OperatorConfirmationArchive{Directory: v.record.dir, Node: c.Node, Plan: c.Plan, Current: c.Current}
	got, err := a.Load(ctx)
	if err != nil || !got.Matches(v.reg, got.Invocation) || got.AcceptedAt.After(time.Now()) || v.Check(ctx) != nil {
		return zero, ErrRecoveryRequired
	}
	return got, nil
}

// The installed custodian checks the reply against its own pin. Passing
// this test cannot replace the independent comparison with the health
// record and audit in ins01SettlementReview.
func (v *INS01RollbackVault) MatchOperator(ctx context.Context, c upgradegrant.RollbackHeartbeatConfirmation) bool {
	if v.Check(ctx) != nil || !v.installed || !c.Matches(v.reg, c.Invocation) || c.AcceptedAt.After(time.Now()) {
		return false
	}
	raw, ok := c.OperatorArchive()
	return ok && hash(raw) == v.commitment && !upgradeReviewExpired(ctx)
}

type INS01RollbackReads struct {
	vault    *INS01RollbackVault
	current  func(context.Context) (string, error)
	operator confirmationRead
}

// The readonly callbacks must stay within the same one-shot session.
func (v *INS01RollbackVault) Reads(current func(context.Context) (string, error), operator confirmationRead) INS01RollbackReads {
	return INS01RollbackReads{v, current, operator}
}

func (v *INS01RollbackVault) Released() bool {
	return v != nil && v.installed && v.bound.Load() && v.released.Load()
}

// The supervisor calls this with an otherwise populated settlement input.
// Ownership of the newly reopened directory lasts until release. In
// particular, no inherited installer credential or open file is needed.
func (r INS01RollbackReads) bind(in *ins01SettlementInput) (func() error, error) {
	v := r.vault
	if in == nil || v == nil || !v.installed || !v.frozen.Load() || v.closed.Load() ||
		r.current == nil || r.operator == nil || in.Health.dir != nil || in.Health.current != nil ||
		in.Health.publish != nil || in.Health.node != "" || in.Health.plan != "" || in.Operator != nil ||
		in.Reviewed != v.reg.Binding.PlanSHA256 || in.Generation != v.reg.Generation ||
		!validHash(in.ReceiptSHA256) || !v.bound.CompareAndSwap(false, true) || !v.record.unchanged() {
		return nil, ErrRecoveryRequired
	}
	fresh, err := ins01PrivateDir(ins01HealthPath)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	holder := v.record
	holder.dir = fresh
	if !holder.unchanged() || !v.handoff.CompareAndSwap(nil, fresh) {
		fresh.Close()
		return nil, ErrRecoveryRequired
	}
	active := func(ctx context.Context) bool {
		return v.handoff.Load() == fresh && v.Check(ctx) == nil && holder.unchanged()
	}
	in.Health = rollbackWitnessArchive{dir: fresh, node: v.reg.Node, plan: v.reg.Binding.PlanSHA256,
		current: func(ctx context.Context) (string, error) {
			if !active(ctx) {
				return "", ErrRecoveryRequired
			}
			pin, err := r.current(ctx)
			if err != nil || !validHash(pin) || !active(ctx) {
				return "", ErrRecoveryRequired
			}
			return pin, nil
		}}
	in.Operator = func(ctx context.Context) (upgradegrant.RollbackHeartbeatConfirmation, error) {
		var zero upgradegrant.RollbackHeartbeatConfirmation
		if !active(ctx) {
			return zero, ErrRecoveryRequired
		}
		c, err := r.operator(ctx)
		if err != nil || !v.MatchOperator(ctx, c) || !active(ctx) {
			return zero, ErrRecoveryRequired
		}
		return c, nil
	}
	return func() error {
		if !v.handoff.CompareAndSwap(fresh, nil) {
			return ErrRecoveryRequired
		}
		ok := holder.unchanged() && v.record.unchanged() && v.pins.unchanged()
		if fresh.Close() != nil || !ok || !v.released.CompareAndSwap(false, true) {
			return ErrRecoveryRequired
		}
		return nil
	}, nil
}
