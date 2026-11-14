//go:build darwin

package checkpoint

import "golang.org/x/sys/unix"

func publishDirectory(fd int, from, to string) error {
	return unix.RenameatxNp(fd, from, fd, to, unix.RENAME_EXCL)
}
