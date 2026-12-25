package serviceinstall

import (
	"os"
	"runtime"

	"golang.org/x/sys/unix"
)

// rollbackGroups samples the unified root, system.slice, node, helper and
// managed forwarding in that order. The caller verifies the root mount and
// independently excludes competing service operations. Zero in a managed
// service slot means verified absence. Unmanaged forwarding stays out of scope.
func rollbackGroups(root *os.File, device uint64, units rollbackUnits, managed bool) ([5]uint64, error) {
	var zero, ids [5]uint64
	if root == nil || device == 0 {
		return zero, ErrRecoveryRequired
	}
	names := []string{nodeUnitName, helperUnitName, networkUnitName}
	controls := [...]string{units.nodeControl, units.helperControl, units.forwardingControl}
	if !managed {
		if units.forwardingControl != "" || units.forwardingChanged != 0 {
			return zero, ErrRecoveryRequired
		}
		names = names[:2]
	}
	for i, name := range names {
		if controls[i] != "" && controls[i] != "/system.slice/"+name {
			return zero, ErrRecoveryRequired
		}
	}
	defer runtime.KeepAlive(root)
	base := int(root.Fd())
	var st unix.Stat_t
	if unix.Fstat(base, &st) != nil || !stoppedGroupDir(st, device) || st.Gid != 0 {
		return zero, ErrRecoveryRequired
	}
	ids[0] = st.Ino
	for _, name := range []string{"memory.max", "memory.swap.max"} {
		if unix.Fstatat(base, name, &st, unix.AT_SYMLINK_NOFOLLOW) != unix.ENOENT {
			return zero, ErrRecoveryRequired
		}
	}

	slice, err := interruptedOpen(base, "system.slice", unix.O_DIRECTORY)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	defer unix.Close(slice)
	if unix.Fstat(slice, &st) != nil || !stoppedGroupDir(st, device) || st.Gid != 0 {
		return zero, ErrRecoveryRequired
	}
	ids[1] = st.Ino
	// Other services may be running in this slice. An inherited freeze
	// or a pending request still disqualifies all service observations.
	thawed := func() bool {
		if !stoppedGroupValue(slice, "cgroup.type", "domain\n") ||
			!stoppedGroupValue(slice, "cgroup.freeze", "0\n") {
			return false
		}
		fd, err := interruptedOpen(slice, "cgroup.events", 0)
		if err != nil {
			return false
		}
		defer unix.Close(fd)
		var events unix.Stat_t
		if unix.Fstat(fd, &events) != nil || !trustedFreezerFile(events) {
			return false
		}
		const empty = "populated 0\nfrozen 0\n"
		var buf [len(empty) + 1]byte
		n, err := unix.Pread(fd, buf[:], 0)
		return err == nil && n == len(empty) && (string(buf[:n]) == empty || string(buf[:n]) == "populated 1\nfrozen 0\n")
	}
	if !thawed() {
		return zero, ErrRecoveryRequired
	}
	for i, name := range names {
		fd, err := interruptedOpen(slice, name, unix.O_DIRECTORY)
		if controls[i] == "" && err == unix.ENOENT {
			continue
		}
		if err != nil {
			return zero, ErrRecoveryRequired
		}
		defer unix.Close(fd)
		if controls[i] == "" || unix.Fstat(fd, &st) != nil || !stoppedGroupDir(st, device) || st.Gid != 0 ||
			!stoppedGroupValue(fd, "cgroup.type", "domain\n") ||
			!stoppedGroupValue(fd, "cgroup.freeze", "0\n") ||
			!stoppedGroupValue(fd, "cgroup.events", "populated 0\nfrozen 0\n") ||
			!stoppedGroupValue(fd, "cgroup.procs", "") || !stoppedGroupValue(fd, "cgroup.threads", "") ||
			!stoppedGroupChildren(fd, false) {
			return zero, ErrRecoveryRequired
		}
		ids[2+i] = st.Ino
	}
	// Keep every opened directory pinned through the last name checks.
	same := func(parent int, name string, inode uint64) bool {
		err := unix.Fstatat(parent, name, &st, unix.AT_SYMLINK_NOFOLLOW)
		if inode == 0 {
			return err == unix.ENOENT
		}
		return err == nil && st.Ino == inode && stoppedGroupDir(st, device) && st.Gid == 0
	}
	if !thawed() {
		return zero, ErrRecoveryRequired
	}
	for i, name := range names {
		if !same(slice, name, ids[2+i]) {
			return zero, ErrRecoveryRequired
		}
	}
	if !same(base, "system.slice", ids[1]) || !same(base, ".", ids[0]) {
		return zero, ErrRecoveryRequired
	}
	return ids, nil
}
