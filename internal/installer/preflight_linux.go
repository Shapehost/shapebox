//go:build linux

package installer

import (
	"errors"
	"github.com/shapehost/shapebox/internal/fsidentity"
	"os"
	"syscall"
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
	return fsidentity.XFSUUID(fd)
}

var errDataDirectoryChanged = errors.New("data directory changed during observation")
