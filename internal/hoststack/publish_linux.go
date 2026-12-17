package hoststack

import "golang.org/x/sys/unix"

// Publish the synced file in one operation. An unsupported filesystem
// must fail rather than fall back to a replacing rename.
func publishFirst(tmp, dst string) error {
	return unix.Renameat2(unix.AT_FDCWD, tmp, unix.AT_FDCWD, dst, unix.RENAME_NOREPLACE)
}
