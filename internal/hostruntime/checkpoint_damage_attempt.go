package hostruntime

import (
	"context"
	"errors"
	"os"
)

// An attempted launch has no ordinary route. Until durable startup and
// manager transfer, only the source activity may populate this slot.
// Fleet shutdown waits for that activity before touching the child.
type damageAttempt struct {
	source string
	lock   *os.File
	child  interface{ stopOwnedProcess() error }
}

// Process-only fencing preserves disks, cgroups, network and journals.
// Keep the handle for a retry if termination could not be established.
func (a *damageAttempt) fence() error {
	if a.child == nil {
		return nil
	}
	if err := a.child.stopOwnedProcess(); err != nil {
		return errors.Join(ErrRecoveryRequired, err)
	}
	a.child = nil
	return nil
}

// Reserve the original source before reading the mutable child slot.
// Only the immutable key and lock are safe to inspect during launch.
func (f *PersistentFleet) beginHeldDamageObservation(ctx context.Context, source, id string) (context.Context, func(), *damageAttempt, *PersistentManager, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	a := f.damageAttempts[id]
	if a == nil || a.source != source || a.lock == nil || source == id || f.managers[id] != nil || f.checkpointActivities[id] != nil {
		return nil, nil, nil, nil, ErrRecoveryRequired
	}
	call, done, err := f.beginRecoveryObservationLocked(ctx, source)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	return call, done, a, f.managers[source], nil
}
