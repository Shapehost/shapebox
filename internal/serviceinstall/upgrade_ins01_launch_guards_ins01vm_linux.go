//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package serviceinstall

import (
	"context"
	"sync/atomic"

	"golang.org/x/sys/unix"
)

// Parent and installer independently retain the installer's DATA holder
// and, from admission closure until handoff, the stopped agent's lock.
// Neither participant takes, releases or transfers the other process's lock.
type ins01StageHolders struct {
	pid         int
	state       restoredObserverState
	reviewed    string
	live        func(context.Context) error
	lost        atomic.Bool
	stage       atomic.Pointer[stageObserver]
	data, agent atomic.Pointer[ins01HeldLock]
}

func (h *ins01StageHolders) held(ctx context.Context, agent bool) bool {
	var st unix.Stat_t
	slot := &h.data
	if agent {
		slot = &h.agent
		if h.state.agent == nil || unix.Fstatat(int(h.state.agent.Fd()), "lock", &st, unix.AT_SYMLINK_NOFOLLOW) != nil || !validUpgradeAgentLock(st) {
			return false
		}
	} else if h.state.data == nil || !rollbackRootMatches(h.state.data, ins01InstallerData) || unix.Fstat(int(h.state.data.Fd()), &st) != nil || st.Mode != unix.S_IFDIR|0700 || st.Uid != 0 || st.Gid != 0 {
		return false
	}
	if slot.Load() == nil {
		candidate, err := ins01FindLockAs(ctx, h.pid, interruptedStamp(st), uint32(st.Mode), agent)
		if err != nil {
			return false
		}
		slot.CompareAndSwap(nil, &candidate)
	}
	current := slot.Load()
	return current != nil && current.dev == st.Dev && current.ino == st.Ino && current.pid == h.pid && current.heldAs(ctx, agent)
}

func (h *ins01StageHolders) check(ctx context.Context, stopped bool) error {
	if h == nil {
		return ErrRecoveryRequired
	}
	if ctx == nil || h.lost.Load() || h.live == nil || h.pid <= 1 || !validHash(h.reviewed) || upgradeReviewExpired(ctx) {
		h.lost.Store(true)
		return ErrRecoveryRequired
	}
	o, _ := ctx.Value(stageGuardKey{}).(*stageObserver)
	if o == nil || o.reviewed != h.reviewed || o.state != h.state || o.failed.Load() || o.retired.Load() ||
		o.admissionClosed.Load() != stopped || h.live(ctx) != nil || !h.held(ctx, false) || stopped && !h.held(ctx, true) || !stopped && h.agent.Load() != nil {
		h.lost.Store(true)
		return ErrRecoveryRequired
	}
	h.stage.CompareAndSwap(nil, o)
	if h.stage.Load() != o || h.live(ctx) != nil || !h.held(ctx, false) || stopped && !h.held(ctx, true) || o.failed.Load() || o.retired.Load() || h.lost.Load() || upgradeReviewExpired(ctx) {
		h.lost.Store(true)
		return ErrRecoveryRequired
	}
	return nil
}
