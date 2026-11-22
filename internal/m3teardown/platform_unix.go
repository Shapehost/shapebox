//go:build unix

package m3teardown

import (
	"errors"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

type fileID struct {
	dev, ino, nlink uint64
	uid, gid        uint32
	// rdev is the device number a character or block device names.
	rdev uint64
}

func identity(s os.FileInfo) (fileID, error) {
	st, ok := s.Sys().(*syscall.Stat_t)
	if !ok {
		return fileID{}, errors.New("file identity unavailable")
	}
	return fileID{dev: uint64(st.Dev), ino: uint64(st.Ino), nlink: uint64(st.Nlink), uid: st.Uid, gid: st.Gid, rdev: uint64(st.Rdev)}, nil
}

const noFollowFlag = unix.O_NOFOLLOW

func deviceNumbers(rdev uint64) (uint32, uint32) { return unix.Major(rdev), unix.Minor(rdev) }

func openNoFollow(path string) (*os.File, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), path), nil
}

func openDirNoFollow(dir string) (*os.File, error) {
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), dir), nil
}

func syncDir(dir string) error {
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	return unix.Fsync(fd)
}

func lockFile(f *os.File) error { return unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB) }
