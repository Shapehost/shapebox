package fsidentity

import (
	"os"
	"strconv"
	"strings"
)

// ExclusiveFlockHeld checks the existing lock without taking or upgrading it.
// A competing owner can release its lock between a failed shared probe
// and a new exclusive request. Inspect only the granted lock on the original
// open file description. Its duplicates share ownership even across processes.
// Callers independently check the live DATA path, mount and inode.
func ExclusiveFlockHeld(fd int, inode uint64) bool {
	if fd < 0 || inode == 0 {
		return false
	}
	raw, err := os.ReadFile("/proc/self/fdinfo/" + strconv.Itoa(fd))
	if err != nil {
		return false
	}
	suffix := ":" + strconv.FormatUint(inode, 10)
	for _, line := range strings.Split(string(raw), "\n") {
		f := strings.Fields(line)
		if len(f) == 9 && f[0] == "lock:" && f[2] == "FLOCK" && f[3] == "ADVISORY" && f[4] == "WRITE" &&
			strings.HasSuffix(f[6], suffix) && f[7] == "0" && f[8] == "EOF" {
			return true
		}
	}
	return false
}
