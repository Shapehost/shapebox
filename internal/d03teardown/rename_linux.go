//go:build linux

package d03teardown

import (
	"errors"

	"golang.org/x/sys/unix"
)

// renameNoReplace keeps the inode and refuses an existing target atomically.
func renameNoReplace(source, target string) error {
	return unix.Renameat2(unix.AT_FDCWD, source, unix.AT_FDCWD, target, unix.RENAME_NOREPLACE)
}

// mountID returns the statx mount identity of path without following a final
// symlink. Two paths can share st_dev yet sit on different (bind) mounts, and
// rename(2) between them fails only after earlier moves have happened.
func mountID(path string) (uint64, error) {
	var st unix.Statx_t
	if err := unix.Statx(unix.AT_FDCWD, path, unix.AT_SYMLINK_NOFOLLOW|unix.AT_STATX_SYNC_AS_STAT, unix.STATX_MNT_ID, &st); err != nil {
		return 0, err
	}
	if st.Mask&unix.STATX_MNT_ID == 0 {
		return 0, errors.New("statx mount id unavailable")
	}
	return st.Mnt_id, nil
}
