//go:build linux

package nodeteardown

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"github.com/shapehost/shapebox/internal/fsidentity"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"golang.org/x/sys/unix"
)

// Safe read-only openers (design §3.5, SEC-16/SEC-65). Every lookup walks
// from the held root descriptor one component at a time with
// O_NOFOLLOW|O_DIRECTORY, so no symlink anywhere on the path is followed and
// every ancestor below the root must be owned by the root UID and not group-
// or world-writable. The final object is only fstatat'd (AT_SYMLINK_NOFOLLOW);
// regular files and directories are opened with O_NOFOLLOW (and O_NONBLOCK),
// and their inode must equal the one stat'd. FIFOs, sockets and devices are
// never opened.

var errUnsafeAncestor = errors.New("unsafe ancestor")
var errAbsent = errors.New("absent")

type fsys struct {
	root    int
	rootUID uint32
	// owned names directories (absolute, plan constants) that the
	// service account owns instead of root: DATA/service-agent. Only that
	// exact directory may be owned by that UID; its ancestors stay root's.
	owned map[string]uint32
}

type observed struct {
	st     unix.Stat_t
	fd     int // -1 unless a regular file or directory was opened
	parent int // parent directory descriptor, owned by the observation
	name   string
}

func (o *observed) close() {
	if o.fd >= 0 {
		unix.Close(o.fd)
	}
	if o.parent >= 0 {
		unix.Close(o.parent)
	}
}

func openFS(root string, rootUID uint32) (*fsys, error) {
	fd, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return &fsys{root: fd, rootUID: rootUID}, nil
}

func (f *fsys) close() { unix.Close(f.root) }

// components splits a clean absolute path; "/" has none.
func components(abs string) ([]string, error) {
	if !cleanAbs(abs) {
		return nil, errors.New("absolute clean path required")
	}
	if abs == "/" {
		return nil, nil
	}
	return strings.Split(abs[1:], "/"), nil
}

func cleanAbs(p string) bool {
	if p == "" || p[0] != '/' || strings.Contains(p, "\x00") {
		return false
	}
	if p == "/" {
		return true
	}
	for _, c := range strings.Split(p[1:], "/") {
		if c == "" || c == "." || c == ".." {
			return false
		}
	}
	return true
}

func (f *fsys) checkAncestor(fd int, abs string) error {
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Mode&0022 != 0 {
		return errUnsafeAncestor
	}
	if st.Uid == f.rootUID {
		return nil
	}
	if uid, ok := f.owned[abs]; ok && st.Uid == uid {
		return nil
	}
	return errUnsafeAncestor
}

// openDir opens the directory abs itself (every component checked as an
// ancestor). errAbsent when a component is missing.
func (f *fsys) openDir(abs string) (int, error) {
	parts, err := components(abs)
	if err != nil {
		return -1, err
	}
	fd, err := unix.Dup(f.root)
	if err != nil {
		return -1, err
	}
	for i, c := range parts {
		next, err := unix.Openat(fd, c, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		unix.Close(fd)
		if errors.Is(err, unix.ENOENT) {
			return -1, errAbsent
		}
		if err != nil {
			// ELOOP/ENOTDIR: a symlink or non-directory on the path.
			return -1, errUnsafeAncestor
		}
		fd = next
		if err = f.checkAncestor(fd, "/"+strings.Join(parts[:i+1], "/")); err != nil {
			unix.Close(fd)
			return -1, err
		}
	}
	return fd, nil
}

// lookup observes abs without following it. errAbsent when it (or a parent)
// does not exist; errUnsafeAncestor when a parent is a symlink, not a
// directory, or not a protected root-owned directory.
func (f *fsys) lookup(abs string) (*observed, error) {
	parts, err := components(abs)
	if err != nil || len(parts) == 0 {
		return nil, errors.New("object path required")
	}
	parent, err := f.openDir("/" + strings.Join(parts[:len(parts)-1], "/"))
	if err != nil {
		return nil, err
	}
	o := &observed{fd: -1, parent: parent, name: parts[len(parts)-1]}
	if err = unix.Fstatat(parent, o.name, &o.st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		o.close()
		if errors.Is(err, unix.ENOENT) {
			return nil, errAbsent
		}
		return nil, err
	}
	kind := o.st.Mode & unix.S_IFMT
	if kind != unix.S_IFREG && kind != unix.S_IFDIR {
		return o, nil
	}
	flags := unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC
	if kind == unix.S_IFDIR {
		flags |= unix.O_DIRECTORY
	}
	fd, err := unix.Openat(parent, o.name, flags, 0)
	if err != nil {
		o.close()
		return nil, errors.New("object changed during observation")
	}
	var now unix.Stat_t
	if unix.Fstat(fd, &now) != nil || now.Dev != o.st.Dev || now.Ino != o.st.Ino || now.Mode&unix.S_IFMT != kind {
		unix.Close(fd)
		o.close()
		return nil, errors.New("object changed during observation")
	}
	o.fd, o.st = fd, now
	return o, nil
}

// observeData observes the DATA directory for the host check: its fstat
// and the filesystem UUID read with env.FilesystemUUID on the same
// descriptor, never through a path, by-uuid, blkid or mountinfo (INS-43). A
// UUID read failure leaves the UUID empty, which CompareDataIdentity refuses
// as unobserved. Anything but a directory is returned unopened, with no
// UUID, for the caller's mode check to refuse.
func observeData(env Environment, f *fsys, data string) (unix.Stat_t, string, error) {
	o, err := f.lookup(data)
	if err != nil {
		return unix.Stat_t{}, "", err
	}
	defer o.close()
	st, uuid := o.st, ""
	if o.fd >= 0 && st.Mode&unix.S_IFMT == unix.S_IFDIR {
		if u, err := env.FilesystemUUID(o.fd); err == nil {
			uuid = u
		}
	}
	if env.renumber != nil {
		st.Dev = env.renumber(st.Dev)
	}
	return st, uuid, nil
}

// stat observes abs by fstatat(AT_SYMLINK_NOFOLLOW) alone: the ancestors
// are checked as in lookup, but the object itself is never opened. It is
// used for secrets and for identity-only checks of archived objects.
func (f *fsys) stat(abs string) (unix.Stat_t, error) {
	var st unix.Stat_t
	parts, err := components(abs)
	if err != nil || len(parts) == 0 {
		return st, errors.New("object path required")
	}
	parent, err := f.openDir("/" + strings.Join(parts[:len(parts)-1], "/"))
	if err != nil {
		return st, err
	}
	defer unix.Close(parent)
	if err = unix.Fstatat(parent, parts[len(parts)-1], &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return st, errAbsent
		}
		return st, err
	}
	return st, nil
}

func (o *observed) kind() string { return kindOf(o.st.Mode) }

func kindOf(mode uint32) string {
	switch mode & unix.S_IFMT {
	case unix.S_IFREG:
		return "file"
	case unix.S_IFDIR:
		return "directory"
	case unix.S_IFLNK:
		return "symlink"
	case unix.S_IFIFO:
		return "fifo"
	case unix.S_IFSOCK:
		return "socket"
	case unix.S_IFCHR, unix.S_IFBLK:
		return "device"
	}
	return "unknown"
}

// Archive objects move by rename. Observe the parent, which must be on
// the same device, so even archived secrets and links remain unopened.
func (f *fsys) stamp(path string, dev uint64) (fsidentity.Stamp, error) {
	fd, e := f.openDir(filepath.Dir(path))
	if e != nil {
		return fsidentity.Stamp{}, e
	}
	defer unix.Close(fd)
	return fsidentity.ObserveFD(fd, dev)
}
func (f *fsys) deviceMatches(path string, stamp fsidentity.Stamp, recorded, live uint64) bool {
	if stamp == (fsidentity.Stamp{}) {
		return recorded == live
	}
	now, e := f.stamp(path, live)
	return e == nil && stamp.Matches(recorded, live, now)
}

func identityOf(st unix.Stat_t) *Identity {
	return &Identity{Type: kindOf(st.Mode), Device: uint64(st.Dev), Inode: st.Ino, Mode: st.Mode & 07777, UID: st.Uid, GID: st.Gid, Links: uint64(st.Nlink)}
}

// readAll reads an opened regular file, refusing more than limit bytes.
func (o *observed) readAll(limit int64) ([]byte, error) {
	if o.fd < 0 || o.st.Mode&unix.S_IFMT != unix.S_IFREG || o.st.Size > limit {
		return nil, errors.New("bounded regular file required")
	}
	f := os.NewFile(uintptr(o.fd), o.name)
	o.fd = -1
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(b)) > limit {
		return nil, errors.New("bounded regular file required")
	}
	return b, nil
}

// sha256 hashes an opened regular file, refusing more than limit bytes.
func (o *observed) sha256(limit int64) (string, error) {
	if o.fd < 0 || o.st.Mode&unix.S_IFMT != unix.S_IFREG || o.st.Size > limit {
		return "", errors.New("bounded regular file required")
	}
	f := os.NewFile(uintptr(o.fd), o.name)
	o.fd = -1
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, limit+1))
	if err != nil || n > limit {
		return "", errors.New("bounded regular file required")
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// names lists an opened directory, sorted, refusing more than limit entries.
func (o *observed) names(limit int) ([]string, error) {
	if o.fd < 0 || o.st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return nil, errors.New("directory required")
	}
	return dirNames(o.fd, limit)
}

func dirNames(fd int, limit int) ([]string, error) {
	dup, err := unix.Openat(fd, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	d := os.NewFile(uintptr(dup), ".")
	defer d.Close()
	names, err := d.Readdirnames(limit + 1)
	if err != nil && err != io.EOF {
		return nil, err
	}
	if len(names) > limit {
		return nil, errors.New("directory entry bound")
	}
	sort.Strings(names)
	return names, nil
}

// linkTarget reads a symlink's text without following it.
func (o *observed) linkTarget() (string, error) {
	if o.st.Mode&unix.S_IFMT != unix.S_IFLNK {
		return "", errors.New("symlink required")
	}
	buf := make([]byte, 4097)
	n, err := unix.Readlinkat(o.parent, o.name, buf)
	if err != nil || n > 4096 {
		return "", errors.New("unreadable link")
	}
	return string(buf[:n]), nil
}
