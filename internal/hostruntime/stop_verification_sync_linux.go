package hostruntime

import (
	"context"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"golang.org/x/sys/unix"
)

// Private barrier only. The caller holds m.mu and the original workspace
// lock. Success proves neither source integrity nor permission to publish.
// Generic cleanup can also mark the slot spent, so only a successful spend
// in this call permits any verification I/O.
func (m *PersistentManager) syncStopVerificationDisksLocked(ctx context.Context, public string, approval executiongrant.StopVerificationApproval) (result error) {
	if m == nil {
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
	live := func() bool {
		return ctx.Err() == nil && s.verificationOwner(m) && s.verification == a && a.session == s &&
			a.spent && a.request == approval.Request && time.Now().Before(deadline)
	}
	if !live() {
		return ErrRecoveryRequired
	}
	p, err := a.pinBindingLocked()
	if err != nil || !live() {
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
		if !live() || p.recheckLocked() != nil {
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
	return nil
}
