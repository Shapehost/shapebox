// Package userclient accesses the authenticated project API without host privileges.
package userclient

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
)

const maxDocument = 2 << 20

type storage struct {
	mutations sync.Map // named mutations in flight within this process
	dir       int
	lock      int
}

// Walk each component without following symlinks, then keep all accesses relative
// to the private directory descriptor. A renamed ancestor cannot redirect writes.
func openStorage(path string) (*storage, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return nil, errors.New("state directory must be a clean absolute path")
	}
	fd, e := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	for i, part := range parts {
		next, err := unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if errors.Is(err, unix.ENOENT) {
			if err = unix.Mkdirat(fd, part, 0700); err == nil {
				next, err = unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
				if err == nil {
					err = unix.Fsync(fd)
				}
			}
		}
		unix.Close(fd)
		if err != nil {
			if next >= 0 {
				unix.Close(next)
			}
			return nil, errors.New("unsafe or inaccessible state directory")
		}
		fd = next
		if i == len(parts)-1 {
			var st unix.Stat_t
			if err = unix.Fstat(fd, &st); err != nil || st.Uid != uint32(os.Geteuid()) || st.Mode&0777 != 0700 {
				unix.Close(fd)
				return nil, errors.New("state directory must be owned by this user with mode 0700")
			}
		}
	}
	s := &storage{dir: fd, lock: -1}
	lock, e := unix.Openat(fd, ".lock", unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if e != nil {
		s.close()
		return nil, errors.New("unsafe state lock")
	}
	s.lock = lock
	if e = privateFile(lock); e != nil {
		s.close()
		return nil, e
	}
	if e = unix.Flock(lock, unix.LOCK_EX|unix.LOCK_NB); e != nil {
		s.close()
		return nil, errors.New("another user client holds the state lock")
	}
	return s, nil
}
func privateFile(fd int) error {
	var st unix.Stat_t
	if e := unix.Fstat(fd, &st); e != nil {
		return e
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0777 != 0600 || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 || st.Size > maxDocument {
		return errors.New("unsafe private state file")
	}
	return nil
}
func (s *storage) close() {
	if s.lock >= 0 {
		unix.Flock(s.lock, unix.LOCK_UN)
		unix.Close(s.lock)
		s.lock = -1
	}
	if s.dir >= 0 {
		unix.Close(s.dir)
		s.dir = -1
	}
}
func (s *storage) read(name string, dst any) error {
	fd, e := unix.Openat(s.dir, name, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return e
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	if e = privateFile(fd); e != nil {
		return e
	}
	data, e := io.ReadAll(io.LimitReader(f, maxDocument+1))
	if e != nil {
		return e
	}
	if len(data) > maxDocument {
		return errors.New("state exceeds bound")
	}
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if e = dec.Decode(dst); e != nil {
		return errors.New("invalid private state")
	}
	var extra any
	if dec.Decode(&extra) != io.EOF {
		return errors.New("invalid trailing private state")
	}
	return unix.Fsync(s.dir)
}
func (s *storage) write(name string, value any) error {
	data, e := json.Marshal(value)
	if e != nil || len(data) > maxDocument {
		return errors.New("state exceeds bound")
	}
	// Existing pending data can only be removed after the same ownership checks.
	pending := name + ".pending"
	for _, n := range []string{name, pending} {
		fd, err := unix.Openat(s.dir, n, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err == nil {
			err = privateFile(fd)
			unix.Close(fd)
			if err != nil {
				return err
			}
			if n == pending {
				if err = unix.Unlinkat(s.dir, n, 0); err != nil {
					return err
				}
			}
		} else if !errors.Is(err, unix.ENOENT) {
			return errors.New("unsafe state target")
		}
	}
	fd, e := unix.Openat(s.dir, pending, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if e != nil {
		return e
	}
	f := os.NewFile(uintptr(fd), pending)
	if _, e = f.Write(data); e == nil {
		e = f.Sync()
	}
	closeErr := f.Close()
	if e != nil {
		return e
	}
	if closeErr != nil {
		return closeErr
	}
	if e = unix.Renameat(s.dir, pending, s.dir, name); e != nil {
		return e
	}
	return unix.Fsync(s.dir)
}
func (s *storage) requestBudget() error {
	fd, e := unix.Openat(s.dir, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if e != nil {
		return e
	}
	f := os.NewFile(uintptr(fd), "state")
	defer f.Close()
	entries, e := f.ReadDir(2051)
	if e != nil && e != io.EOF {
		return e
	}
	if len(entries) > 2050 {
		return errors.New("request history limit reached; use another private state directory")
	}
	count := 0
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), "request-") && !strings.HasSuffix(entry.Name(), ".pending") {
			count++
		}
	}
	if count >= 1024 {
		return errors.New("request history limit reached")
	}
	return nil
}
