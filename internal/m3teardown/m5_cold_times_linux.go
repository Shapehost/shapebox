//go:build linux

package m3teardown

import (
	"errors"
	"os"
	"syscall"
)

// fileTimes is a file's status-change and modification times (ns). A file
// that was removed and created again, even on a reused inode number, has a
// new ctime; nothing that only reads it changes either.
func fileTimes(fi os.FileInfo) (ctime, mtime int64, err error) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, errors.New("no stat times")
	}
	return st.Ctim.Nano(), st.Mtim.Nano(), nil
}
