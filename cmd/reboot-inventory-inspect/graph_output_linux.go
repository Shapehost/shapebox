//go:build linux

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"golang.org/x/sys/unix"
)

// Graph export is an explicit private observation artifact, never a write into
// the retained root. Interrupted output remains exclusive and cannot be retried
// over the same path or mistaken for a complete registration.
func writeGraphArtifact(name, root string, raw []byte) error {
	if !filepath.IsAbs(name) || filepath.Clean(name) != name || name == root || strings.HasPrefix(name, root+"/") || len(raw) == 0 || len(raw) > 2*hostruntime.MaxRebootContractBytes {
		return errors.New("invalid graph output")
	}
	parent := filepath.Dir(name)
	fd, e := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if e != nil {
		return e
	}
	for _, part := range strings.Split(strings.TrimPrefix(parent, "/"), "/") {
		next, e := unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		unix.Close(fd)
		if e != nil {
			return e
		}
		fd = next
		var st unix.Stat_t
		if unix.Fstat(fd, &st) != nil || st.Uid != 0 || st.Mode&0022 != 0 {
			unix.Close(fd)
			return errors.New("unsafe graph parent")
		}
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&07777 != 0700 {
		return errors.New("graph parent must be private")
	}
	out, e := unix.Openat(fd, filepath.Base(name), unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if e != nil {
		return e
	}
	file := os.NewFile(uintptr(out), "graph artifact")
	if _, e = file.Write(raw); e != nil {
		file.Close()
		return e
	}
	if e = file.Sync(); e != nil {
		file.Close()
		return e
	}
	if e = file.Close(); e != nil {
		return e
	}
	return unix.Fsync(fd)
}
