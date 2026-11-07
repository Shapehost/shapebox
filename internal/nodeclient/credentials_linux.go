//go:build linux

package nodeclient

import (
	"errors"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

func readCredential(path string) ([]byte, error) {
	if !credentialPath(path) {
		return nil, errors.New("unsupported service credential path")
	}
	return readCredentialFile(path)
}

// The caller restricts the public entrypoint to the fixed service credential names.
func readCredentialFile(path string) ([]byte, error) {
	for p := path; ; p = filepath.Dir(p) {
		s, e := os.Lstat(p)
		if e != nil {
			return nil, e
		}
		owner, ok := s.Sys().(*syscall.Stat_t)
		if !ok || owner.Uid != 0 || s.Mode()&os.ModeSymlink != 0 || s.Mode().Perm()&0022 != 0 {
			return nil, errors.New("untrusted credential namespace")
		}
		if p == path {
			if !s.Mode().IsRegular() || s.Mode().Perm()&0222 != 0 {
				return nil, errors.New("credential must be immutable regular file")
			}
		} else if !s.IsDir() {
			return nil, errors.New("credential ancestor must be directory")
		}
		if p == "/" {
			break
		}
	}
	fd, e := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	st, e := f.Stat()
	if e != nil {
		return nil, e
	}
	owner, ok := st.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != 0 || !st.Mode().IsRegular() || st.Mode().Perm()&0222 != 0 {
		return nil, errors.New("credential changed during open")
	}
	var fs unix.Statfs_t
	if e = unix.Fstatfs(fd, &fs); e != nil {
		return nil, e
	}
	if fs.Flags&unix.ST_RDONLY == 0 {
		return nil, errors.New("credential mount must be read-only")
	}
	b, e := io.ReadAll(io.LimitReader(f, 16385))
	if e != nil {
		return nil, e
	}
	if len(b) == 0 || len(b) > 16384 {
		return nil, errors.New("credential size outside bounds")
	}
	return b, nil
}
