package serviceinstall

import (
	"os"
	"runtime"

	"golang.org/x/sys/unix"
)

// Rollback services and the active, exited forwarding oneshot must
// have no processes, threads, children or freeze requests.
func emptyUpgradeServiceGroup(fd int, device uint64, helper bool) (unix.Stat_t, bool) {
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || !upgradeGroupDir(st, device, helper) ||
		!stoppedGroupValue(fd, "cgroup.type", "domain\n") ||
		!stoppedGroupValue(fd, "cgroup.freeze", "0\n") ||
		!stoppedGroupValue(fd, "cgroup.events", "populated 0\nfrozen 0\n") ||
		!stoppedGroupValue(fd, "cgroup.procs", "") || !stoppedGroupValue(fd, "cgroup.threads", "") ||
		!stoppedGroupChildren(fd, false) {
		return unix.Stat_t{}, false
	}
	return st, true
}

// Forwarding is outside the seven resource envelope groups. Check its
// service directory under the same system.slice, including when systemd
// reports no control path. Zero denotes absence or unmanaged forwarding.
func readForwardingGroup(root *os.File, device, sliceID uint64, managed bool, control string) (uint64, error) {
	if !managed {
		if control != "" {
			return 0, ErrRecoveryRequired
		}
		return 0, nil
	}
	if root == nil || sliceID == 0 || device == 0 || control != "" && control != "/system.slice/"+networkUnitName {
		return 0, ErrRecoveryRequired
	}
	defer runtime.KeepAlive(root)
	base := int(root.Fd())
	slice, err := interruptedOpen(base, "system.slice", unix.O_DIRECTORY)
	if err != nil {
		return 0, ErrRecoveryRequired
	}
	defer unix.Close(slice)
	var st unix.Stat_t
	if unix.Fstat(slice, &st) != nil || st.Ino != sliceID || !stoppedGroupDir(st, device) || st.Gid != 0 {
		return 0, ErrRecoveryRequired
	}
	var inode uint64
	if control != "" {
		fd, err := interruptedOpen(slice, networkUnitName, unix.O_DIRECTORY)
		if err != nil {
			return 0, ErrRecoveryRequired
		}
		defer unix.Close(fd)
		group, ok := emptyUpgradeServiceGroup(fd, device, false)
		if !ok {
			return 0, ErrRecoveryRequired
		}
		inode = group.Ino
	}
	err = unix.Fstatat(slice, networkUnitName, &st, unix.AT_SYMLINK_NOFOLLOW)
	if inode == 0 && err != unix.ENOENT || inode != 0 && (err != nil || st.Ino != inode || !stoppedGroupDir(st, device) || st.Gid != 0) {
		return 0, ErrRecoveryRequired
	}
	if unix.Fstatat(base, "system.slice", &st, unix.AT_SYMLINK_NOFOLLOW) != nil || st.Ino != sliceID || !stoppedGroupDir(st, device) || st.Gid != 0 {
		return 0, ErrRecoveryRequired
	}
	return inode, nil
}
