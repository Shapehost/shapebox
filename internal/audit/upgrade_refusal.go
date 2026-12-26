package audit

import (
	"context"
	"database/sql"
	"sync"
	"sync/atomic"
	"time"
)

// UpgradeRefusals is a single-writer window for one verified administrator.
// The issuer must share it across that actor's sessions and target nodes.
// It does not authenticate callers, authorize upgrades or coordinate replicas.
type UpgradeRefusals struct {
	actor    string
	now      func() time.Time
	mu       sync.Mutex
	windows  map[string]upgradeRefusalWindow
	failures atomic.Uint64
}

type upgradeRefusalWindow struct {
	until      time.Time
	suppressed int64
}

func NewUpgradeRefusals(actor string) *UpgradeRefusals {
	return &UpgradeRefusals{actor: actor, now: time.Now, windows: make(map[string]upgradeRefusalWindow)}
}

// Failures counts invalid inputs and failed writes for later metrics collection.
func (u *UpgradeRefusals) Failures() uint64 { return u.failures.Load() }

// Record is best effort after the request outcome is final and its transaction
// has rolled back. Call only for a verified administrator's policy refusal,
// never for throttling, infrastructure errors or an internal retry.
func (u *UpgradeRefusals) Record(ctx context.Context, db *sql.DB, node, reason string) {
	event, emit, err := u.reserve(ctx, node, reason, u.now)
	if err != nil {
		u.failures.Add(1)
		return
	}
	if !emit {
		return
	}
	// Keep the reservation even on an ambiguous commit. Retrying could duplicate
	// a committed event. Do not retain node, session or request data in the map.
	write, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	if db != nil {
		tx, beginErr := db.BeginTx(write, nil)
		if beginErr == nil {
			if RecordAndCommit(write, tx, event) != nil {
				u.failures.Add(1)
			}
			return
		}
	}
	// No transaction began. Preserve the previous count alongside any
	// requests suppressed while waiting for a connection.
	u.failures.Add(1)
	u.mu.Lock()
	defer u.mu.Unlock()
	state := u.windows[reason]
	state.suppressed = min(int64(maxSafeInt), state.suppressed+event.Details["suppressed"].(int64))
	u.windows[reason] = state
}

func (u *UpgradeRefusals) reserve(ctx context.Context, node, reason string, clock func() time.Time) (Event, bool, error) {
	e := Admin(u.actor, "node.upgrade.authorize", OutcomeRefused).Target("", node).Reason(reason).With("suppressed", int64(0)).fill(ctx)
	// Validate before allocating a bucket. Only registry reasons can enter it.
	if _, err := validate(e); err != nil {
		return Event{}, false, err
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	now := clock()
	state := u.windows[reason]
	if now.Before(state.until) {
		if state.suppressed < maxSafeInt {
			state.suppressed++
		}
		u.windows[reason] = state
		return Event{}, false, nil
	}
	u.windows[reason] = upgradeRefusalWindow{until: now.Add(time.Minute)}
	return e.With("suppressed", state.suppressed), true, nil
}
