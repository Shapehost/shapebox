//go:build linux

package createkill

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"golang.org/x/sys/unix"
)

// RootFS reads logical absolute paths below Root without following any
// symlink, magic link or "..": every open is openat2 with RESOLVE_BENEATH and
// RESOLVE_NO_SYMLINKS from a descriptor of Root. Production uses Root "/".
type RootFS struct{ Root string }

func (r RootFS) open(path string, flags int) (*os.File, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || strings.IndexByte(path, 0) >= 0 {
		return nil, errHostile
	}
	root, e := unix.Open(r.Root, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	defer unix.Close(root)
	rel := strings.TrimPrefix(path, "/")
	if rel == "" {
		rel = "."
	}
	fd, e := unix.Openat2(root, rel, &unix.OpenHow{Flags: uint64(flags | unix.O_CLOEXEC | unix.O_NOFOLLOW), Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
	if e == unix.ELOOP || e == unix.EXDEV {
		return nil, errHostile
	}
	if e != nil {
		return nil, e
	}
	return os.NewFile(uintptr(fd), path), nil
}

// Stat returns the entry kind of path. A symlink anywhere is hostile.
func (r RootFS) Stat(path string) (Entry, error) {
	f, e := r.open(path, unix.O_PATH)
	if errors.Is(e, unix.ENOENT) || errors.Is(e, unix.ENOTDIR) {
		return Entry{}, nil
	}
	if e != nil {
		return Entry{}, e
	}
	defer f.Close()
	var st unix.Stat_t
	if e = unix.Fstat(int(f.Fd()), &st); e != nil {
		return Entry{}, e
	}
	return Entry{Exists: true, Dir: st.Mode&unix.S_IFMT == unix.S_IFDIR, Regular: st.Mode&unix.S_IFMT == unix.S_IFREG, Size: st.Size}, nil
}

// ReadFile reads at most bound bytes of a regular file; more is an error.
func (r RootFS) ReadFile(path string, bound int64) ([]byte, error) {
	f, e := r.open(path, unix.O_RDONLY|unix.O_NONBLOCK)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	var st unix.Stat_t
	if e = unix.Fstat(int(f.Fd()), &st); e != nil {
		return nil, e
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, errHostile
	}
	b, e := io.ReadAll(io.LimitReader(f, bound+1))
	if e != nil {
		return nil, e
	}
	if int64(len(b)) > bound {
		return nil, errors.New("file exceeds bound")
	}
	return b, nil
}

// List returns the sorted names of a directory (at most 4096).
func (r RootFS) List(path string) ([]string, error) {
	f, e := r.open(path, unix.O_RDONLY|unix.O_DIRECTORY)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	names, e := f.Readdirnames(4097)
	if e != nil && e != io.EOF {
		return nil, e
	}
	if len(names) > 4096 {
		return nil, errors.New("directory exceeds bound")
	}
	sort.Strings(names)
	return names, nil
}

// WriteControl writes value to an existing cgroup control file. It is the
// only write the payload makes (cgroup.freeze).
func (r RootFS) WriteControl(path, value string) error {
	if !strings.HasPrefix(path, "/sys/fs/cgroup/") || filepath.Base(path) != "cgroup.freeze" || value != "0" && value != "1" {
		return errors.New("only cgroup.freeze 0 or 1 below /sys/fs/cgroup may be written")
	}
	f, e := r.open(path, unix.O_WRONLY)
	if e != nil {
		return e
	}
	defer f.Close()
	var st unix.Stat_t
	if e = unix.Fstat(int(f.Fd()), &st); e != nil {
		return e
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return errHostile
	}
	_, e = f.WriteString(value)
	return e
}
