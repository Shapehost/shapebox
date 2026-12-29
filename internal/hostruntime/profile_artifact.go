package hostruntime

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// openProfileArtifact checks the same root-owned, protected ancestry as
// trusted, but walks one component at a time from the open filesystem root.
// The caller retains the checked file through verification. An ancestor
// moved after its open cannot redirect the next lookup.
func openProfileArtifact(path string) (*os.File, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errors.New("absolute clean path required")
	}
	if path == "/" {
		return nil, errUntrustedNamespace
	}
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	var root unix.Stat_t
	if err := unix.Fstat(fd, &root); err != nil || !trustedProfileComponent(root, true) {
		unix.Close(fd)
		return nil, errUntrustedNamespace
	}
	parts := strings.Split(path[1:], "/")
	for i, name := range parts {
		next, err := openProfileComponent(fd, name, i != len(parts)-1)
		unix.Close(fd)
		if err != nil {
			return nil, err
		}
		fd = next
	}
	return os.NewFile(uintptr(fd), path), nil
}

func trustedProfileComponent(st unix.Stat_t, directory bool) bool {
	if st.Uid != 0 || st.Mode&0022 != 0 {
		return false
	}
	if directory {
		return st.Mode&unix.S_IFMT == unix.S_IFDIR
	}
	return st.Mode&unix.S_IFMT == unix.S_IFREG
}

// Refuse special files before opening them. Repeat the checks on the
// opened descriptor and require the device and inode seen before the open.
func openProfileComponent(parent int, name string, directory bool) (int, error) {
	var before, opened unix.Stat_t
	if err := unix.Fstatat(parent, name, &before, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return -1, err
	}
	if !trustedProfileComponent(before, directory) {
		return -1, errUntrustedNamespace
	}
	flags := unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC
	if directory {
		flags |= unix.O_DIRECTORY
	}
	fd, err := unix.Openat(parent, name, flags, 0)
	if err != nil {
		return -1, err
	}
	if err = unix.Fstat(fd, &opened); err != nil || !trustedProfileComponent(opened, directory) || opened.Dev != before.Dev || opened.Ino != before.Ino {
		unix.Close(fd)
		return -1, errUntrustedNamespace
	}
	return fd, nil
}
