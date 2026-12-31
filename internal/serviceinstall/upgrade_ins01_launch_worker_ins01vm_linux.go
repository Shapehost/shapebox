//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package serviceinstall

import (
	"context"
	"os"
	"runtime"
	"sync/atomic"

	"github.com/shapehost/shapebox/internal/fsidentity"
	"golang.org/x/sys/unix"
)

// Keep the exact directory lock acquired during the verified cycle. The
// active agent replaces its retention record even when no work is pending.
// A new flock here would leave a gap between reconstruction and review.
// The lifetime lock file belongs to the node until it actually stops.
type ins01WorkerHold struct {
	file            *os.File
	state           restoredObserverState
	dev, ino, mount uint64
	lost            atomic.Bool
}

func (h *ins01WorkerHold) retain(ctx context.Context, state restoredObserverState, cycle *os.File) error {
	if h == nil || h.file != nil || h.lost.Load() || upgradeReviewExpired(ctx) || state.data == nil || state.agent == nil || cycle == nil {
		return ErrRecoveryRequired
	}
	defer runtime.KeepAlive(cycle)
	stamp, mount, ok := upgradeAgentLockParent(cycle)
	if !ok || !fsidentity.ExclusiveFlockHeld(int(cycle.Fd()), stamp.Ino) {
		return ErrRecoveryRequired
	}
	fd, err := unix.FcntlInt(cycle.Fd(), unix.F_DUPFD_CLOEXEC, 6)
	if err != nil {
		return ErrRecoveryRequired
	}
	h.file = os.NewFile(uintptr(fd), cycle.Name())
	h.state, h.dev, h.ino, h.mount = state, stamp.Dev, stamp.Ino, mount
	if !h.intact(ctx) {
		h.close()
		return ErrRecoveryRequired
	}
	return nil
}

func (h *ins01WorkerHold) close() error {
	if h.file == nil {
		return nil
	}
	f := h.file
	h.file = nil
	h.lost.Store(true)
	return f.Close()
}

// Check the original open description, the borrowed state and the live
// name. This is only an exclusion check. The installer separately compares
// complete journal stamps around its observations and authorized writes.
func (h *ins01WorkerHold) intact(ctx context.Context) bool {
	if h == nil || h.lost.Load() || h.file == nil || h.state.data == nil || upgradeReviewExpired(ctx) {
		return false
	}
	defer runtime.KeepAlive(h.file)
	matches := func(f *os.File) bool {
		s, m, ok := upgradeAgentLockParent(f)
		return ok && m == h.mount && s.Dev == h.dev && s.Ino == h.ino
	}
	files := upgradeJournalSnapshot{stamps: make(map[string]upgradeJournalStamp)}
	named, err := files.open(h.state.data, "service-agent", true)
	if err != nil {
		h.lost.Store(true)
		return false
	}
	ok := matches(named) && matches(h.state.agent) && matches(h.file) && fsidentity.ExclusiveFlockHeld(int(h.file.Fd()), h.ino)
	if named.Close() != nil || !ok {
		h.lost.Store(true)
		return false
	}
	return !h.lost.Load() && !upgradeReviewExpired(ctx)
}
