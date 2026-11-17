//go:build linux || darwin

package main

import "golang.org/x/sys/unix"

func statFilesystem(path string) (filesystemStat, bool) {
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		return filesystemStat{}, false
	}
	bsize := float64(uint64(st.Bsize))
	return filesystemStat{free: float64(st.Bavail) * bsize, size: float64(st.Blocks) * bsize, inodes: float64(st.Ffree)}, true
}
