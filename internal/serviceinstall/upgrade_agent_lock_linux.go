package serviceinstall

import (
	"os"
	"runtime"

	"github.com/shapehost/shapebox/internal/fsidentity"
	"golang.org/x/sys/unix"
)

// The stopped agent must already have created its private lock. Borrow
// the caller's state directory under DATA and exclude cooperating clients
// until the pre-start comparison is complete. Release before starting.
type upgradeAgentLock struct {
	held         *os.File
	parent, file upgradeJournalStamp
	mount        uint64
	lost         bool
}

func upgradeAgentLockParent(state *os.File) (upgradeJournalStamp, uint64, bool) {
	var dir unix.Stat_t
	var mount unix.Statx_t
	if state == nil {
		return upgradeJournalStamp{}, 0, false
	}
	defer runtime.KeepAlive(state)
	fd := int(state.Fd())
	if unix.Fstat(fd, &dir) != nil || dir.Mode != unix.S_IFDIR|0700 || dir.Uid != UID || dir.Gid != GID || dir.Nlink == 0 ||
		unix.Statx(fd, "", unix.AT_EMPTY_PATH, unix.STATX_MNT_ID, &mount) != nil ||
		mount.Mask&unix.STATX_MNT_ID == 0 || mount.Mnt_id == 0 {
		return upgradeJournalStamp{}, 0, false
	}
	return interruptedStamp(dir), mount.Mnt_id, true
}

func validUpgradeAgentLock(st unix.Stat_t) bool {
	return st.Mode == unix.S_IFREG|0600 && st.Uid == UID && st.Gid == GID && st.Nlink == 1 && st.Size == 0
}

func pinUpgradeAgentLock(state *os.File) (*upgradeAgentLock, error) {
	parent, mount, ok := upgradeAgentLockParent(state)
	if !ok {
		return nil, ErrRecoveryRequired
	}
	defer runtime.KeepAlive(state)
	dir := int(state.Fd())
	var listed unix.Stat_t
	if unix.Fstatat(dir, "lock", &listed, unix.AT_SYMLINK_NOFOLLOW) != nil || !validUpgradeAgentLock(listed) {
		return nil, ErrRecoveryRequired
	}
	fd, err := unix.Openat2(dir, "lock", &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_NOCTTY | unix.O_CLOEXEC,
		Resolve: drainResolve | unix.RESOLVE_NO_XDEV,
	})
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	l := &upgradeAgentLock{held: os.NewFile(uintptr(fd), "lock"), parent: parent, file: interruptedStamp(listed), mount: mount}
	var opened unix.Stat_t
	if unix.Fstat(fd, &opened) != nil || !validUpgradeAgentLock(opened) || interruptedStamp(opened) != l.file ||
		unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != nil || !l.matches(state) {
		l.close()
		return nil, ErrRecoveryRequired
	}
	return l, nil
}

// Check the original open file description without reacquiring a lost
// lock. Reopen the name with NO_XDEV to refuse even a same-inode bind.
func (l *upgradeAgentLock) matches(state *os.File) bool {
	if l == nil || l.held == nil || l.lost {
		return false
	}
	l.lost = true
	parent, mount, ok := upgradeAgentLockParent(state)
	if !ok || parent != l.parent || mount != l.mount {
		return false
	}
	defer runtime.KeepAlive(state)
	defer runtime.KeepAlive(l.held)
	named, err := unix.Openat2(int(state.Fd()), "lock", &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_CLOEXEC,
		Resolve: drainResolve | unix.RESOLVE_NO_XDEV,
	})
	if err != nil {
		return false
	}
	defer unix.Close(named)
	fd := int(l.held.Fd())
	for _, probe := range []int{named, fd} {
		var st unix.Stat_t
		if unix.Fstat(probe, &st) != nil || !validUpgradeAgentLock(st) || interruptedStamp(st) != l.file {
			return false
		}
	}
	parent, mount, ok = upgradeAgentLockParent(state)
	l.lost = !ok || parent != l.parent || mount != l.mount || !fsidentity.ExclusiveFlockHeld(fd, l.file.Ino)
	return !l.lost
}

func (l *upgradeAgentLock) close() error {
	if l == nil || l.held == nil {
		return ErrRecoveryRequired
	}
	held := l.held
	l.held = nil
	if held.Close() != nil {
		return ErrRecoveryRequired
	}
	return nil
}
