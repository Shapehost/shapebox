package serviceinstall

import "golang.org/x/sys/unix"

// Only fixed single components are opened. The caller enforces O_NOFOLLOW
// and compares the device and inode against the descriptor-relative lookup.
func openRetirementEntry(parent int, name string, flags int) (int, error) {
	return unix.Openat(parent, name, flags, 0)
}
