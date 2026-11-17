package hostruntime

import "context"

// LookupTransitionAmbiguous returns only the completed protected retirement.
// A receipt published before its ownership commit remains pending and must be
// repaired through a fresh authorized preparation; absence is never synthesized.
func (f *PersistentFleet) LookupTransitionAmbiguous(ctx context.Context, c TransitionAmbiguousCommand) (TransitionAmbiguousResult, bool, error) {
	var zero TransitionAmbiguousResult
	if !c.Valid() {
		return zero, false, ErrInvalid
	}
	resume := c.Execution.Request.Command
	m, done, call, err := f.transitionTerminalManager(ctx, resume)
	if err != nil {
		return zero, false, err
	}
	defer done()
	defer m.releasePrelaunchBorrowedLock(f)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.lock == nil {
		m.lock, err = persistentLock(m.p.Workspace)
		if err != nil {
			return zero, false, err
		}
	}
	graph, err := readCheckpointAccountingProjection(call, m.p)
	if err != nil {
		return zero, false, err
	}
	result, found := graph.transitionAmbiguousResults[resume.Identity.OperationID]
	if !found {
		return zero, false, nil
	}
	if !result.ValidFor(c) {
		return zero, false, ErrProfileConflict
	}
	owner := graph.transitionOwners[resume.Manifest.Source.SuspendOperationID]
	if owner.AmbiguousRetirement == nil || *owner.AmbiguousRetirement != result.StoreRetirement() {
		return zero, false, nil
	}
	return result, true, nil
}
