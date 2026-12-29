package hostruntime

import (
	"context"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"golang.org/x/sys/unix"
)

// A signed timestamp uses wall time. The local challenge and caller
// deadlines may use the monotonic clock. Recheck both even when their
// ordering has changed since the approval was consumed.
func stopVerificationLive(now, created, deadline time.Time, approval executiongrant.StopVerificationApproval) bool {
	wall := now.UTC()
	return !wall.Before(approval.IssuedAt) && wall.Before(approval.ExpiresAt) &&
		now.Before(created.Add(executiongrant.MaxLifetime)) && now.Before(deadline)
}

// Private, synchronous handoff for the original authorized call only.
// Hold f.mu then m.mu throughout shutdownOriginalLocked. Bind the session
// before shutdown and use the original command's node and generation.
// The only output is the pinned session slot. No delivery or publication.
func (f *PersistentFleet) stopTimeoutHandoffLocked(ctx context.Context, m *PersistentManager, node, generation, stop string) func(shutdownBackend, ShutdownEvidence, error) {
	s, _ := m.session.(*persistentSession)
	return func(backend shutdownBackend, result ShutdownEvidence, failure error) {
		if s == nil || backend != s || m.session != s || ctx.Err() != nil || s.verification != nil {
			return
		}
		if _, err := f.challengeStopStorageLocked(m, node, generation, stop, result, failure); err == nil && ctx.Err() != nil {
			s.verification.spent = true
		}
	}
}

// Keep the route observed by the original helper before handing out the
// challenge. Hold fleet.mu then manager.mu. A failed pin retires the slot
// and cannot be repaired by constructing a new challenge on delivery.
func (f *PersistentFleet) challengeStopStorageLocked(m *PersistentManager, node, generation, stop string, result ShutdownEvidence, failure error) (executiongrant.StopVerificationRequest, error) {
	var zero executiongrant.StopVerificationRequest
	if f == nil || m == nil {
		return zero, ErrRecoveryRequired
	}
	s, ok := m.session.(*persistentSession)
	if !ok || s == nil || f.managers[s.id] != m {
		return zero, ErrRecoveryRequired
	}
	r, err := s.challengeStopVerificationLocked(m, node, generation, stop, result, failure)
	if err != nil {
		return zero, err
	}
	a := s.verification
	route, err := f.pinStopRouteLocked(a)
	if err != nil || !a.original.matchesLocked(s) {
		a.spent = true
		return zero, ErrRecoveryRequired
	}
	// Establish the storage baseline before handing out the challenge.
	// No disk sync or source verification is authorized here.
	storage, err := a.pinBindingLocked()
	if err != nil || storage.spent || !route.namedLocked() || !a.original.matchesLocked(s) ||
		!time.Now().Before(a.created.Add(executiongrant.MaxLifetime)) {
		a.spent = true
		return zero, ErrRecoveryRequired
	}
	a.route, a.storage = route, storage
	return r, nil
}

// Private barrier only. The caller holds f.mu, then m.mu and the original
// workspace lock. Never resolve a missing manager through a new route. Success does not authorize publication.
// Generic cleanup can also mark the slot spent, so only a successful spend
// in this call permits any verification I/O.
func (f *PersistentFleet) verifyStopStorageLocked(ctx context.Context, m *PersistentManager, public string, approval executiongrant.StopVerificationApproval) (result error) {
	if f == nil || m == nil || f.managers[approval.Request.OperationID] != m {
		return ErrRecoveryRequired
	}
	s, ok := m.session.(*persistentSession)
	if !ok || s == nil || s.verification == nil {
		return ErrRecoveryRequired
	}
	a := s.verification
	deadline, err := m.spendStopVerificationLocked(ctx, public, approval)
	if err != nil {
		return ErrRecoveryRequired
	}
	// Consume the slot even if the helper changed while the approval was
	// outstanding. Compare against the challenge before the first fleet
	// read and keep that same baseline through the final route check.
	original := a.original
	live := func() bool {
		return ctx.Err() == nil && s.verificationOwner(m) && s.verification == a && a.session == s &&
			original.matchesLocked(s) && a.spent && a.request == approval.Request && stopVerificationLive(time.Now(), a.created, deadline, approval)
	}
	if !live() {
		return ErrRecoveryRequired
	}
	route := a.route
	if route == nil || route.fleet != f || route.attempt != a || route.recheckLocked() != nil || !live() {
		return ErrRecoveryRequired
	}
	// Recheck the retained route after closing the verification descriptors.
	// A successful disk comparison alone cannot establish fleet ownership.
	defer func() {
		if result == nil && (!live() || !route.namedLocked() || !live()) {
			result = ErrRecoveryRequired
		}
	}()
	// Only the spend bit may advance. Keep the challenge's original disk,
	// launch and journal observations throughout all verification barriers.
	if a.storage == nil || a.storage.attempt != a || a.storage.spent {
		return ErrRecoveryRequired
	}
	p := *a.storage
	p.spent = true
	if p.recheckLocked() != nil || !live() || !route.namedLocked() || !live() {
		return ErrRecoveryRequired
	}

	attemptCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	stop := context.AfterFunc(m.ctx, cancel)
	defer stop()
	resourcesAbsent := func() bool {
		return live() && s.p.networkWorkspace == m.p.networkWorkspace &&
			s.stopResourcesAbsent(attemptCtx) && live()
	}
	if !resourcesAbsent() {
		return ErrRecoveryRequired
	}

	// Acquire both files before flushing either one. The inventory opener
	// compares an O_PATH pin before reopening that exact regular file.
	names := [...]string{"root.ext4", "data.ext4"}
	var disks [2]int
	for i, name := range names {
		fd, err := openInventoryRegularOrDirectory(p.owner.jailfd, name, p.owner.disks[i])
		if err != nil {
			return ErrRecoveryRequired
		}
		defer func() {
			if unix.Close(fd) != nil || !live() {
				result = ErrRecoveryRequired
			}
		}()
		disks[i] = fd
		if !live() {
			return ErrRecoveryRequired
		}
	}
	// A sync may block. Compare both open descriptors and the named
	// ownership, launch and shutdown records before and after each sync.
	current := func() bool {
		if !live() || !route.namedLocked() || !live() || p.recheckLocked() != nil || !live() || !route.namedLocked() {
			return false
		}
		for i, fd := range disks {
			var st unix.Stat_t
			if unix.Fstat(fd, &st) != nil || !inventorySameStat(st, p.owner.disks[i]) {
				return false
			}
		}
		return live()
	}
	if !current() {
		return ErrRecoveryRequired
	}
	for i, fd := range disks {
		if durableSyncFD(fd, "stop-verification:"+names[i]) != nil || !current() {
			return ErrRecoveryRequired
		}
	}
	// The signed deadline bounds both fresh reads. Neither worker can
	// outlive this call, even on cancellation or a digest mismatch.
	if verifyPersistentSources(attemptCtx, a.session.p) != nil || !current() || !resourcesAbsent() || !current() {
		return ErrRecoveryRequired
	}
	// Sync the same per-operation work directory as ordinary Stop,
	// resolving beneath the retained workspace lock rather than a path.
	work, err := deleteOpen(int(p.lock.Fd()), "persistent-disks/"+p.session.id)
	if err != nil {
		return ErrRecoveryRequired
	}
	defer func() {
		if unix.Close(work) != nil || !live() {
			result = ErrRecoveryRequired
		}
	}()
	var st unix.Stat_t
	if unix.Fstat(work, &st) != nil || !inventorySameStat(st, p.owner.work) || !current() ||
		durableSyncFD(work, "stop-verification-work") != nil || !current() ||
		durableSyncFD(int(p.lock.Fd()), "stop-verification-workspace") != nil || !current() || !resourcesAbsent() || !current() {
		return ErrRecoveryRequired
	}
	// A full fleet scan can block. Keep the disk descriptors open and
	// compare disk identities and released resources again after the scan.
	if route.recheckLocked() != nil || !current() || !resourcesAbsent() || !current() {
		return ErrRecoveryRequired
	}
	return nil
}
