//go:build linux

package d03teardown

import "golang.org/x/sys/unix"

// renameNoReplace keeps the inode and refuses an existing target atomically.
func renameNoReplace(source, target string) error {
	return unix.Renameat2(unix.AT_FDCWD, source, unix.AT_FDCWD, target, unix.RENAME_NOREPLACE)
}
