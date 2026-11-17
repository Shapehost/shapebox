package hostruntime

import "context"

// LookupTransitionResume returns only a committed, signed historical launch.
// It never repairs partial publication or acquires authority to launch again.
func (f *PersistentFleet) LookupTransitionResume(ctx context.Context, c TransitionResumeCommand, public string) (TransitionResumeResult, bool, error) {
	var zero TransitionResumeResult
	if !c.Valid() || public == "" {
		return zero, false, ErrInvalid
	}
	m, done, call, err := f.transitionTerminalManagerForRepair(ctx, c, true)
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
	g, err := readCheckpointAccountingProjection(call, m.p)
	if err != nil {
		return zero, false, err
	}
	r, found := g.transitionResumed[c.Identity.OperationID]
	if !found {
		return zero, false, nil
	}
	a, ok := g.transitionAuthorizations[c.Identity.OperationID]
	if !ok || !a.Valid(public) || a.Execution.Request.Command.SHA256() != c.SHA256() || !r.ValidForExecution(a.Execution) || r.Status.StartedAt.Before(a.Grant.Payload.IssuedAt) || !r.Status.StartedAt.Before(a.Grant.Payload.ExpiresAt) {
		return zero, false, ErrProfileConflict
	}
	o, ok := g.transitionOwners[c.Manifest.Source.SuspendOperationID]
	if !ok || !o.ValidFor(c.Manifest) || o.Resume != c.ResumeIdentity() || o.Transition != c.Proof || o.Runtime == nil || *o.Runtime != r.Runtime || (o.Phase != "transition_running" && o.Phase != "transition_exited" && o.Phase != "transition_retired") {
		return zero, false, ErrRecoveryRequired
	}
	return r, true, nil
}
