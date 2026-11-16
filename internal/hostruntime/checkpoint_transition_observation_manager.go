package hostruntime

import (
	"context"
	"time"
)

// ObserveTransitionOwnership reads existing terminal evidence under the fleet
// gate and workspace lock. Fresh observation authority is verified by the helper
// transport; the configured issuer here verifies the original launch signature.
func (f *PersistentFleet) ObserveTransitionOwnership(ctx context.Context, q TransitionOwnershipObservationRequest, public string) (TransitionOwnershipObservationResult, error) {
	var zero TransitionOwnershipObservationResult
	if !q.ValidAt(time.Now().UTC()) || public == "" || ctx.Err() != nil {
		return zero, ErrInvalid
	}
	ctx, cancel := context.WithDeadline(ctx, q.ExpiresAt)
	defer cancel()
	m, done, call, err := f.transitionTerminalManager(ctx, q.Resume.Command)
	if err != nil {
		return zero, err
	}
	defer done()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.session != nil {
		return zero, ErrRecoveryRequired
	}
	if m.lock == nil {
		lock, err := persistentLock(m.p.Workspace)
		if err != nil {
			return zero, err
		}
		m.lock = lock
		defer func() { m.lock.Close(); m.lock = nil }()
	}
	first, err := readTransitionOwnershipObservation(call, m.p, q, public)
	if err != nil {
		return zero, err
	}
	// Repeat the exact protected graph and journals, without creating or repairing
	// a receipt. A changed owner or authorization makes this observation unusable.
	second, err := readTransitionOwnershipObservation(call, m.p, q, public)
	if err != nil {
		return zero, err
	}
	first.ObservedAt = second.ObservedAt
	if first.SHA256() != second.SHA256() || !q.ValidAt(time.Now().UTC()) || call.Err() != nil {
		return zero, ErrRecoveryRequired
	}
	return second, nil
}
func readTransitionOwnershipObservation(ctx context.Context, p Profile, q TransitionOwnershipObservationRequest, public string) (TransitionOwnershipObservationResult, error) {
	var zero TransitionOwnershipObservationResult
	if !q.ValidAt(time.Now().UTC()) || ctx.Err() != nil {
		return zero, ErrRecoveryRequired
	}
	g, err := readCheckpointAccountingProjection(ctx, p)
	if err != nil {
		return zero, err
	}
	c := q.Resume.Command
	id := c.Identity.OperationID
	owner, ok := g.transitionOwners[c.Manifest.Source.SuspendOperationID]
	result, found := g.transitionResumed[id]
	authorization, signed := g.transitionAuthorizations[id]
	exit, exited := g.exited[id]
	if !ok || !found || !signed || !exited || result.SHA256() != q.Resume.SHA256() || !authorization.Valid(public) || !result.ValidForExecution(authorization.Execution) || owner.ResumeExit == nil || *owner.ResumeExit != exit {
		return zero, ErrRecoveryRequired
	}
	prepared, err := readPersistentPrepared(p.Workspace, id)
	if err != nil {
		return zero, err
	}
	launched, err := readPersistentLaunched(p.Workspace, id)
	if err != nil {
		return zero, err
	}
	runtime := q.Resume.Runtime
	if launched.Validate(prepared) != nil || prepared.CommandSHA256 != c.SHA256() || prepared.ProfileSHA256 != profileHash(p) || prepared.RuntimeProfileSHA256 != p.RuntimeShape().SHA256() || prepared.RuntimeUID != p.UID || prepared.RuntimeGID != p.GID || prepared.BootID != runtime.HostBootID || launched.Process.PID != runtime.PID || launched.Process.StartTicks != runtime.StartTicks || prepared.Cgroup.Device != runtime.CgroupDevice || prepared.Cgroup.Inode != runtime.CgroupInode {
		return zero, ErrRecoveryRequired
	}
	hash, err := prepared.SHA256()
	if err != nil {
		return zero, err
	}
	out := TransitionOwnershipObservationResult{Version: 1, Request: q, Ownership: owner, ExecutionGrant: authorization.Grant, PreparedSHA256: hash, LaunchedSHA256: snapshotHash(launched), ExitProofSHA256: snapshotHash(exit), ObservedAt: time.Now().UTC()}
	if !out.ValidForIssuer(q, public) || ctx.Err() != nil {
		return zero, ErrRecoveryRequired
	}
	return out, nil
}
