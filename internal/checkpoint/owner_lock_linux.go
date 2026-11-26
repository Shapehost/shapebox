//go:build linux

package checkpoint

import (
	"os"
	"strconv"
	"strings"
)

// exclusiveFlockHeld reads the kernel's record of locks owned by this exact
// open file description (/proc/self/fdinfo lists only locks whose owning file
// is this descriptor's file; waiters are not listed). It requires a granted
// FLOCK WRITE lock on inode ino. Any read or parse failure fails closed.
func exclusiveFlockHeld(fd int, ino uint64) bool {
	raw, e := os.ReadFile("/proc/self/fdinfo/" + strconv.Itoa(fd))
	if e != nil {
		return false
	}
	suffix := ":" + strconv.FormatUint(ino, 10)
	for _, line := range strings.Split(string(raw), "\n") {
		// lock:	1: FLOCK  ADVISORY  WRITE <pid> <maj>:<min>:<ino> 0 EOF
		f := strings.Fields(line)
		if len(f) >= 7 && f[0] == "lock:" && f[2] == "FLOCK" && f[3] == "ADVISORY" && f[4] == "WRITE" && strings.HasSuffix(f[6], suffix) {
			return true
		}
	}
	return false
}
