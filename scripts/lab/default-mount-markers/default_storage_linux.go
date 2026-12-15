package main

import (
	"golang.org/x/sys/unix"

	"github.com/shapehost/shapebox/internal/installer"
)

func openStorageDir(parent int, name string) (directory, error) {
	fd, err := unix.Openat(parent, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return directory{}, err
	}
	var st unix.Stat_t
	var sx unix.Statx_t
	if unix.Fstat(fd, &st) != nil || unix.Statx(fd, "", unix.AT_EMPTY_PATH, unix.STATX_MNT_ID, &sx) != nil ||
		sx.Mask&unix.STATX_MNT_ID == 0 || sx.Mnt_id == 0 {
		unix.Close(fd)
		return directory{}, unix.ESTALE
	}
	return directory{fd: fd, uid: st.Uid, gid: st.Gid, mode: uint32(st.Mode) & 07777, device: uint64(st.Dev), inode: st.Ino, mount: sx.Mnt_id}, nil
}

func readCapacity(fd int) (string, uint64, int64, error) {
	var fs unix.Statfs_t
	if unix.Fstatfs(fd, &fs) != nil || fs.Type != unix.XFS_SUPER_MAGIC || fs.Flags&unix.ST_RDONLY != 0 {
		return "", 0, 0, unix.ESTALE
	}
	uuid, err := installer.FilesystemUUIDOf(fd)
	return uuid, fs.Bavail, int64(fs.Bsize), err
}
