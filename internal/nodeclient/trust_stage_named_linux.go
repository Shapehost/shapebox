//go:build linux

package nodeclient

import (
	"os"
	"path/filepath"
	"runtime"

	"golang.org/x/sys/unix"
)

// After locking, refuse a pin that teardown has already moved. The fresh
// descriptors are for comparison only. All I/O stays on the original pins.
func trustStageNamesMatch(d *trustStageDirs) bool {
	return d != nil && trustStageNameMatches(d.state) && trustStageNameMatches(d.ca)
}

func trustStageNameMatches(dir *os.File) bool {
	if dir == nil || !filepath.IsAbs(dir.Name()) {
		return false
	}
	defer runtime.KeepAlive(dir)
	held := int(dir.Fd())
	named, err := unix.Openat2(unix.AT_FDCWD, dir.Name(), &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return false
	}
	defer unix.Close(named)

	// A bind mount can preserve the device and inode but change the mount.
	const mask = unix.STATX_MNT_ID | unix.STATX_INO
	var a, b unix.Statx_t
	return unix.Statx(held, "", unix.AT_EMPTY_PATH, mask, &a) == nil &&
		unix.Statx(named, "", unix.AT_EMPTY_PATH, mask, &b) == nil &&
		a.Mask&mask == mask && b.Mask&mask == mask &&
		a.Mnt_id != 0 && a.Mnt_id == b.Mnt_id &&
		a.Dev_major == b.Dev_major && a.Dev_minor == b.Dev_minor && a.Ino == b.Ino
}
