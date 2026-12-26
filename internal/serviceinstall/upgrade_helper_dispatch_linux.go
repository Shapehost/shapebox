package serviceinstall

import (
	"context"
	"time"
)

const helperBudgetUsec = 60_000_000

type helperDispatch struct {
	clock                  func() (uint64, error)
	boundary               func(context.Context) (uint64, error)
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
	lower, err := d.clock()
	if err != nil || lower == 0 || first.nodeChanged > lower || first.helperChanged > lower || first.forwardingChanged > lower || upgradeReviewExpired(step) {
		return zero, 0, ErrRecoveryRequired
	}
	// Bracket the supervisor's single observation on this same host. Its
	// timestamp anchors all health reviews. Waiting for the boundary must
	// not extend the dispatch deadline or hide a later clock regression.
	from, last := lower, lower
	valid := func() bool {
		now, err := d.clock()
		if err != nil || now < last || now-lower >= helperBudgetUsec || upgradeReviewExpired(step) {
			return false
		}
		last = now
		return true
	}
	if d.boundary != nil {
		from, err = d.boundary(step)
		if err != nil || from < lower || !valid() || from > last {
			return zero, 0, ErrRecoveryRequired
		}
		// The supervisor may block on a journal scan. Recheck stopped units
		// and writer authority within the original window before systemctl.
		current, err := d.observe(step, installed)
		if err != nil || current != first || !valid() {
			return zero, 0, ErrRecoveryRequired
		}
	}
	if upgradeReviewExpired(step) || d.start(step) != nil || !valid() || d.record(step) != nil || !valid() {
		return zero, 0, ErrRecoveryRequired
	}
	return first, from, nil
}

func (u rollbackUnits) unchangedPeers(now stoppedUpgradeUnits) bool {
	return now.bootID == u.bootID && now.node.changed == u.nodeChanged && now.node.control == u.nodeControl && now.forwarding.changed == u.forwardingChanged && now.forwarding.control == u.forwardingControl
}
