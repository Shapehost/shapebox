package serviceinstall

import (
	"context"
	"time"
)

const helperBudgetUsec = 60_000_000

type helperDispatch struct {
	clock                  func() (uint64, error)
	observe                func(context.Context, Plan) (rollbackUnits, error)
	prepare, start, record func(context.Context) error
}

// Only the active writer may dispatch. Losing systemctl's reply does not
// cancel a queued job. No error path here retries or infers a stopped unit.
func (d helperDispatch) run(ctx context.Context, installed Plan, boot string) (rollbackUnits, uint64, error) {
	var zero rollbackUnits
	if upgradeReviewExpired(ctx) || d.clock == nil || d.observe == nil || d.prepare == nil || d.start == nil || d.record == nil || boot == "" {
		return zero, 0, ErrRecoveryRequired
	}
	first, err := d.observe(ctx, installed)
	if err != nil || first.bootID != boot || first.nodeChanged == 0 || first.helperChanged == 0 ||
		(first.forwardingChanged != 0) != (installed.Forwarding != nil) || installed.Forwarding == nil && first.forwardingControl != "" ||
		upgradeReviewExpired(ctx) || d.prepare(ctx) != nil || upgradeReviewExpired(ctx) {
		return zero, 0, ErrRecoveryRequired
	}
	second, err := d.observe(ctx, installed)
	if err != nil || first != second || upgradeReviewExpired(ctx) {
		return zero, 0, ErrRecoveryRequired
	}
	step, cancel := context.WithTimeout(ctx, helperBudgetUsec*time.Microsecond)
	defer cancel()
	from, err := d.clock()
	if err != nil || from == 0 || first.nodeChanged > from || first.helperChanged > from || first.forwardingChanged > from || upgradeReviewExpired(step) || d.start(step) != nil {
		return zero, 0, ErrRecoveryRequired
	}
	last := from
	valid := func() bool {
		now, err := d.clock()
		if err != nil || now < last || now-from >= helperBudgetUsec || upgradeReviewExpired(step) {
			return false
		}
		last = now
		return true
	}
	if !valid() || d.record(step) != nil || !valid() {
		return zero, 0, ErrRecoveryRequired
	}
	return first, from, nil
}

func (u rollbackUnits) unchangedPeers(now stoppedUpgradeUnits) bool {
	return now.bootID == u.bootID && now.node.changed == u.nodeChanged && now.node.control == u.nodeControl && now.forwarding.changed == u.forwardingChanged && now.forwarding.control == u.forwardingControl
}
