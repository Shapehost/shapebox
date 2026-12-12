//go:build linux

package installer

import (
	"errors"
	"os"
	"syscall"
	"unsafe"
)

func openArtifact(path string) (*os.File, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), path), nil
}
func probeKVM() error {
	info, err := os.Lstat("/dev/kvm")
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeCharDevice == 0 || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("not a KVM device")
	}
	fd, err := syscall.Open("/dev/kvm", syscall.O_RDWR|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), "/dev/kvm")
	defer f.Close()
	after, err := f.Stat()
	if err != nil || !os.SameFile(info, after) {
		return errors.New("KVM device changed")
	}
	return nil
}
func owner(info os.FileInfo) (uint32, bool) {
	s, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return s.Uid, true
}
func identity(info os.FileInfo) (uint64, uint64) {
	s, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0
	}
	return uint64(s.Dev), s.Ino
}
func storage(path string) (uint64, string, error) {
	var s syscall.Statfs_t
	if err := syscall.Statfs(path, &s); err != nil {
		return 0, "", err
	}
	return storageStats(s)
}
func storageStats(s syscall.Statfs_t) (uint64, string, error) {
	if s.Flags&1 != 0 {
		return 0, "", errors.New("read-only data filesystem")
	}
	if s.Bsize <= 0 || s.Bavail > ^uint64(0)/uint64(s.Bsize) {
		return 0, "", errors.New("filesystem size overflow")
	}
	kind := "other"
	if s.Type == 0x58465342 {
		kind = "xfs"
	}
	return s.Bavail * uint64(s.Bsize), kind, nil
}
func cgroupV2() bool {
	var s syscall.Statfs_t
	return syscall.Statfs("/sys/fs/cgroup", &s) == nil && s.Type == 0x63677270
}

// XFS_IOC_FSGEOMETRY is _IOR('X', 126, struct xfs_fsop_geom), the version 5
// geometry of include/uapi/linux/xfs_fs.h (Linux 5.1 and later, so present
// on Ubuntu 24.04's 6.8), with the asm-generic ioctl encoding of amd64 and
// arm64. struct xfs_fsop_geom is 256 bytes: eight __u32 (32 bytes) and four
// __u64 (32 bytes) come first, so uuid[16] starts at byte 64. The older
// _V1 (nr 100) and _V4 (nr 124) geometries are 112 bytes and are not used.
// The generic FS_IOC_GETFSUUID only exists from Linux 6.10, so it would be
// ENOTTY on 6.8. Any filesystem but XFS answers ENOTTY here, which preflight
// already refuses (XFS only).
const (
	xfsIocFSGeometry  = 0x8100587e
	xfsFSGeometrySize = 256
	xfsGeometryUUIDAt = 64
)

// errDataDirectoryChanged: the directory opened for the UUID is not the one
// whose device and inode were observed.
var errDataDirectoryChanged = errors.New("data directory changed during observation")

// filesystemUUID returns the XFS superblock UUID (sb_uuid, stored on disk,
// what blkid and xfs_admin -u show) of the filesystem holding the directory
// path, which must still be the directory (device, inode) observed: the
// ioctl runs on the descriptor whose fstat gave that identity. The all-zero
// UUID is refused.
func filesystemUUID(path string, device, inode uint64) (string, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return "", err
	}
	defer syscall.Close(fd)
	var st syscall.Stat_t
	if err = syscall.Fstat(fd, &st); err != nil {
		return "", err
	}
	if uint64(st.Dev) != device || st.Ino != inode {
		return "", errDataDirectoryChanged
	}
	return FilesystemUUIDOf(fd)
}

// FilesystemUUIDOf returns the XFS superblock UUID of the filesystem that
// holds the open descriptor fd. A caller that compares the UUID with an
// object's identity must pass the descriptor it fstat'd for that identity,
// never one found by path, by-uuid, blkid or a mountinfo scan (INS-43).
// Any filesystem but XFS answers ENOTTY; the all-zero UUID is refused.
func FilesystemUUIDOf(fd int) (string, error) {
	var geometry [xfsFSGeometrySize]byte
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), xfsIocFSGeometry, uintptr(unsafe.Pointer(&geometry))); e != 0 {
		return "", e
	}
	var uuid [16]byte
	copy(uuid[:], geometry[xfsGeometryUUIDAt:])
	return formatFSUUID(uuid)
}
