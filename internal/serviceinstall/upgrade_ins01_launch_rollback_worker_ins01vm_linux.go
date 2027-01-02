//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && (ins01rollback || (ins01fleet && ins01report && !ins01interrupt))

package serviceinstall

import (
	"context"
	"time"

	"golang.org/x/sys/unix"
)

// The installer's hold ends when the child exits. Settlement is a new
// observation. Exclude whole exec cycles again before taking its first
// snapshot, including idle cycles which replace the retention record.
// Never take the live node's lifetime lock or retry a journal comparison.
type ins01SettlementWorker struct {
	hold ins01WorkerHold
	lock upgradeJournalStamp
}

func (w *ins01SettlementWorker) acquire(ctx context.Context, state restoredObserverState) (result error) {
	if w.hold.file != nil || w.hold.lost.Load() || upgradeReviewExpired(ctx) || state.data == nil || state.agent == nil {
		return ErrRecoveryRequired
	}
	files := upgradeJournalSnapshot{stamps: make(map[string]upgradeJournalStamp)}
	dir, err := files.open(state.data, "service-agent", true)
	if err != nil {
		return ErrRecoveryRequired
	}
	defer func() {
		if dir.Close() != nil {
			result = ErrRecoveryRequired
		}
		if result != nil {
			w.hold.close()
		}
	}()
	before, mount, ok := upgradeAgentLockParent(state.agent)
	opened, current, valid := upgradeAgentLockParent(dir)
	if !ok || !valid || before.Dev != opened.Dev || before.Ino != opened.Ino || mount != current {
		return ErrRecoveryRequired
	}
	var lock unix.Stat_t
	fd := int(dir.Fd())
	if unix.Fstatat(fd, "lock", &lock, unix.AT_SYMLINK_NOFOLLOW) != nil || !validUpgradeAgentLock(lock) {
		return ErrRecoveryRequired
	}
	w.lock = interruptedStamp(lock)
	wait, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	for !upgradeReviewExpired(wait) {
		err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			if w.hold.retain(wait, state, dir) != nil || !w.intact(wait) {
				return ErrRecoveryRequired
			}
			return nil
		}
		if err != unix.EWOULDBLOCK {
			return ErrRecoveryRequired
		}
		select {
		case <-wait.Done():
			return ErrRecoveryRequired
		case <-time.After(5 * time.Millisecond):
		}
	}
	return ErrRecoveryRequired
}

func (w *ins01SettlementWorker) intact(ctx context.Context) bool {
	if !w.hold.intact(ctx) {
		return false
	}
	var named unix.Stat_t
	dir := w.hold.file
	if unix.Fstatat(int(dir.Fd()), "lock", &named, unix.AT_SYMLINK_NOFOLLOW) != nil ||
		!validUpgradeAgentLock(named) || interruptedStamp(named) != w.lock ||
		!upgradeAgentRecordAbsent(dir, "exec-retention.json.pending") {
		w.hold.lost.Store(true)
		return false
	}
	return !upgradeReviewExpired(ctx)
}
