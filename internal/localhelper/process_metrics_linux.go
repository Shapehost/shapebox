//go:build linux

package localhelper

import (
	"math"
	"syscall"
)

// maxOpenFiles is the helper's soft RLIMIT_NOFILE, or -1 when unreadable.
func maxOpenFiles() int64 {
	var l syscall.Rlimit
	if syscall.Getrlimit(syscall.RLIMIT_NOFILE, &l) != nil || l.Cur > math.MaxInt64 {
		return -1
	}
	return int64(l.Cur)
}
