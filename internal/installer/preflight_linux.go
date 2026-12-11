//go:build linux

package installer

import (
	"errors"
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
