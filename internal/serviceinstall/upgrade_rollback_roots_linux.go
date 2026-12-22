package serviceinstall

import (
	"os"
	"runtime"

	"golang.org/x/sys/unix"
)

// Compare the protected path with the caller's held directory. A bind
// mount can expose the same device and inode under a different mount ID.
// The caller still has to exclude namespace changes throughout review.
func rollbackRootMatches(dir *os.File, expected string) bool {
	if dir == nil || dir.Name() != expected || rootPath(expected, true) != nil {
		return false
	}
	defer runtime.KeepAlive(dir)
	held := int(dir.Fd())
	var original unix.Stat_t
	if unix.Fstat(held, &original) != nil || original.Mode&unix.S_IFMT != unix.S_IFDIR ||
		original.Uid != 0 || original.Gid != 0 || original.Mode&0022 != 0 {
		return false
	}

	// The installed directories can live on their own mounts. Reopen
	// without following links in any component and compare both pins.
	fresh, err := unix.Openat2(unix.AT_FDCWD, expected, &unix.OpenHow{
		Flags: unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return false
	}
	defer unix.Close(fresh)
	var a, b unix.Statx_t
	if unix.Statx(held, "", unix.AT_EMPTY_PATH, unix.STATX_MNT_ID, &a) != nil ||
		unix.Statx(fresh, "", unix.AT_EMPTY_PATH, unix.STATX_MNT_ID, &b) != nil ||
		a.Mask&unix.STATX_MNT_ID == 0 || b.Mask&unix.STATX_MNT_ID == 0 || a.Mnt_id == 0 || a.Mnt_id != b.Mnt_id {
		return false
	}
	var opened, named unix.Stat_t
	return unix.Fstat(fresh, &opened) == nil && interruptedStamp(opened) == interruptedStamp(original) &&
		rootPath(expected, true) == nil && unix.Lstat(expected, &named) == nil &&
		interruptedStamp(named) == interruptedStamp(original)
}

// Keep the caller's pin separate from the descriptor we own. Closing
// the latter must not unlock an unrelated caller or close its pin.
type rollbackDirectoryLock struct {
	pin, held   *os.File
	stamp       upgradeJournalStamp
	systemUnits bool
}

func lockRollbackConfig(pin *os.File, expected string) (rollbackDirectoryLock, error) {
	return lockRollbackDirectory(pin, expected, false)
}

func lockRollbackDirectory(pin *os.File, expected string, systemUnits bool) (rollbackDirectoryLock, error) {
	if !rollbackRootMatches(pin, expected) {
		return rollbackDirectoryLock{}, ErrRecoveryRequired
	}
	held, err := lockData(expected)
	if err != nil {
		return rollbackDirectoryLock{}, ErrRecoveryRequired
	}
	stamp, err := lockedUpgradeDirectoryStamp(held, systemUnits)
	lock := rollbackDirectoryLock{pin: pin, held: held, stamp: stamp, systemUnits: systemUnits}
	if err != nil || !lock.intact() {
		held.Close()
		return rollbackDirectoryLock{}, ErrRecoveryRequired
	}
	return lock, nil
}

func (l rollbackDirectoryLock) intact() bool {
	if l.held == nil || !rollbackRootMatches(l.pin, l.held.Name()) || !rollbackRootMatches(l.held, l.held.Name()) {
		return false
	}
	stamp, err := lockedUpgradeDirectoryStamp(l.held, l.systemUnits)
	return err == nil && stamp == l.stamp
}
