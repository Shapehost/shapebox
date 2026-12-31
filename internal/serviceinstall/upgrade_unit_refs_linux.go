//go:build linux

package serviceinstall

import (
	"context"
	"sync"
	"time"
)

// A stopped, disabled unit can be collected once the job completes. Keeping
// a reference on this one sender preserves the manager's observations. It
// never substitutes for the process, unit, cgroup or journal checks.
type upgradeUnitBus interface {
	owner(context.Context) (string, error)
	reference(ctx context.Context, owner, unit string, acquire bool) error
	close() error
}

type upgradeUnitRefs struct {
	self    *upgradeUnitRefs
	mu      sync.Mutex
	bus     upgradeUnitBus
	manager string
	count   int
	lost    bool
}

const upgradeBusTimeout = 2 * time.Second

func upgradeRefNames() [2]string {
	return [2]string{nodeUnitName, helperUnitName}
}

func holdUpgradeUnits(ctx context.Context, open func(context.Context) (upgradeUnitBus, error)) (*upgradeUnitRefs, error) {
	if upgradeReviewExpired(ctx) || open == nil {
		return nil, ErrRecoveryRequired
	}
	step, cancel := context.WithTimeout(ctx, upgradeBusTimeout)
	defer cancel()
	bus, err := open(step)
	if err != nil || bus == nil {
		if bus != nil {
			bus.close()
		}
		return nil, ErrRecoveryRequired
	}
	r := &upgradeUnitRefs{bus: bus}
	r.self = r
	complete := false
	defer func() {
		if !complete {
			r.release()
		}
	}()
	r.manager, err = bus.owner(step)
	if err != nil || r.manager == "" || upgradeReviewExpired(step) {
		return nil, ErrRecoveryRequired
	}
	for _, name := range upgradeRefNames() {
		if upgradeReviewExpired(step) || bus.reference(step, r.manager, name, true) != nil {
			return nil, ErrRecoveryRequired
		}
		r.count++
		if !r.sameManager(step) {
			return nil, ErrRecoveryRequired
		}
	}
	complete = true
	return r, nil
}

// Calls on one attempt are serialized. Neither a later matching reply
// nor another connection can restore a failed observation.
func (r *upgradeUnitRefs) sameManager(ctx context.Context) bool {
	if upgradeReviewExpired(ctx) {
		return false
	}
	owner, err := r.bus.owner(ctx)
	return err == nil && owner == r.manager && !upgradeReviewExpired(ctx)
}

func (r *upgradeUnitRefs) check(ctx context.Context) error {
	if r == nil || r.self != r || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	step, cancel := context.WithTimeout(ctx, upgradeBusTimeout)
	defer cancel()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.lost || r.bus == nil || r.count != len(upgradeRefNames()) || !r.sameManager(step) {
		r.lost = true
		return ErrRecoveryRequired
	}
	return nil
}

// Clean up from the original sender in reverse order. A lost sender
// releases its own references on disconnect. Never obtain a new one.
func (r *upgradeUnitRefs) release() error {
	if r == nil || r.self != r {
		return ErrRecoveryRequired
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.bus == nil {
		return ErrRecoveryRequired
	}
	cleanup, cancel := context.WithTimeout(context.Background(), upgradeBusTimeout)
	defer cancel()
	names := upgradeRefNames()
	ok := !r.lost && r.count == len(names)
	for r.count > 0 && r.count <= len(names) {
		if !r.sameManager(cleanup) || r.bus.reference(cleanup, r.manager, names[r.count-1], false) != nil {
			ok = false
			break
		}
		r.count--
	}
	if ok && !r.sameManager(cleanup) {
		ok = false
	}
	err := r.bus.close()
	r.bus = nil
	if err != nil || !ok || upgradeReviewExpired(cleanup) {
		return ErrRecoveryRequired
	}
	return nil
}
