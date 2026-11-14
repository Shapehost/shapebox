//go:build linux

package serviceinstall

import (
	"errors"
	"golang.org/x/sys/unix"
)

func memoryKernelBoundary() error {
	for path, magic := range map[string]int64{"/proc": unix.PROC_SUPER_MAGIC, "/sys/fs/cgroup": unix.CGROUP2_SUPER_MAGIC} {
		var st unix.Statfs_t
		if e := unix.Statfs(path, &st); e != nil {
			return e
		}
		if int64(st.Type) != magic {
			return errors.New("memory observation requires procfs and unified cgroup")
		}
	}
	return rootPath("/sys/fs/cgroup"+nodeMemoryCgroup, true)
}

func memoryProcBoundary() error {
	var st unix.Statfs_t
	if e := unix.Statfs("/proc", &st); e != nil {
		return e
	}
	if int64(st.Type) != unix.PROC_SUPER_MAGIC {
		return errors.New("host total requires procfs")
	}
	return nil
}
