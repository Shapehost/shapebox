//go:build linux

package serviceinstall

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"github.com/shapehost/shapebox/internal/fsidentity"
	"golang.org/x/sys/unix"
)

// errUnprotectedPath is rootPath's refusal of a component that is not a
// root-owned, unwritable non-symlink (a planted link or a foreign root).
var errUnprotectedPath = errors.New("root-owned protected path required")

func rootPath(path string, dir bool) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return errors.New("absolute clean path required")
	}
	for p := path; ; p = filepath.Dir(p) {
		s, e := os.Lstat(p)
		if e != nil {
			return e
		}
		st, ok := s.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 || s.Mode()&os.ModeSymlink != 0 || s.Mode().Perm()&0022 != 0 {
			return errUnprotectedPath
		}
		if dir || p != path {
			if !s.IsDir() {
				return errors.New("directory required")
			}
		} else if !s.Mode().IsRegular() {
			return errors.New("regular file required")
		}
		if p == "/" {
			return nil
		}
	}
}
func fileIdentity(path string) (uint64, uint64, uint32, uint32, error) {
	s, e := os.Lstat(path)
	if e != nil {
		return 0, 0, 0, 0, e
	}
	st, ok := s.Sys().(*syscall.Stat_t)
	if !ok || s.Mode()&os.ModeSymlink != 0 {
		return 0, 0, 0, 0, errors.New("unsafe file identity")
	}
	return uint64(st.Dev), st.Ino, st.Uid, st.Gid, nil
}
func lockData(path string) (*os.File, error) {
	fd, e := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(fd), path)
	if e = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); e != nil {
		f.Close()
		return nil, errors.New("installation already running")
	}
	return f, nil
}

func requireNoUpgradeJournal(data *os.File) error {
	var st unix.Stat_t
	err := unix.Fstatat(int(data.Fd()), "service-upgrade", &st, unix.AT_SYMLINK_NOFOLLOW)
	if err == unix.ENOENT {
		return nil
	}
	if err != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return ErrRecoveryRequired
	}
	return ErrUpgradedInstallation
}

func readRegular(path string, limit int64) (*os.File, error) {
	fd, e := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(fd), path)
	s, e := f.Stat()
	if e != nil || !s.Mode().IsRegular() || s.Size() > limit {
		f.Close()
		return nil, errors.New("bounded regular input required")
	}
	return f, nil
}

// Check identity and read at most one name on the same descriptor. An
// unreadable directory or an uncertain identity is never evidence of absence.
func emptyRecoveryRegistry(r record) bool {
	fd, err := unix.Open(r.Path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return false
	}
	f := os.NewFile(uintptr(fd), r.Path)
	defer f.Close()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Ino != r.Inode || st.Uid != 0 || st.Gid != GID || st.Mode&07777 != 0700 {
		return false
	}
	dev := uint64(st.Dev)
	stamp, err := fsidentity.ObserveFD(fd, dev)
	if err != nil || !r.Stamp.Matches(r.Device, dev, stamp) {
		return false
	}
	names, err := f.Readdirnames(1)
	return err == io.EOF && len(names) == 0
}
