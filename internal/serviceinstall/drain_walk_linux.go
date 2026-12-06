//go:build linux

package serviceinstall

// SEC-86: the forwarding drain walks the workspace by descriptor.
//
// filepath.WalkDir lists every directory by path. A directory exchanged with
// a symlink (renameat2 RENAME_EXCHANGE) after its entry was listed as a
// directory, or the workspace itself exchanged after the drain checked it, is
// followed, and the drain verifies a copy outside the tree. walkWorkspace
// pins the workspace once without following a final symlink and opens each
// directory below its parent's descriptor with openat2 (no symlink or magic
// link in any component, never above the parent), so the walk only ever
// lists the directories it opened. The callback receives the descriptor of
// the entry's parent, and the guest file journal is read below it.
//
// openat2 exists since Linux 5.6; the supported hosts run 6.8
// (docs/supported-versions.md). A kernel without it fails the open (ENOSYS)
// and the drain refuses: there is no fallback to a path open.

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"golang.org/x/sys/unix"
)

const drainResolve = unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS

// drainWalkFunc is fs.WalkDirFunc with the descriptor of the directory that
// holds the entry (nil for the workspace itself).
type drainWalkFunc func(path string, d fs.DirEntry, parent *os.File, err error) error

// openDrainAt opens rel below dir with openat2 under drainResolve. O_NOFOLLOW
// and O_CLOEXEC are always added.
func openDrainAt(dir *os.File, rel string, flags int) (*os.File, error) {
	fd, e := unix.Openat2(int(dir.Fd()), rel, &unix.OpenHow{Flags: uint64(flags | unix.O_NOFOLLOW | unix.O_CLOEXEC), Resolve: drainResolve})
	runtime.KeepAlive(dir)
	path := filepath.Join(dir.Name(), rel)
	if e != nil {
		return nil, &os.PathError{Op: "openat2", Path: path, Err: e}
	}
	return os.NewFile(uintptr(fd), path), nil
}

// drainLinkRefused maps the kernel's refusal of a directory that is not one
// (a symlink, another object, a crossing out of the parent) to
// ErrRecoveryRequired, as the walk refuses a listed symlink.
func drainLinkRefused(e error) error {
	if errors.Is(e, unix.ELOOP) || errors.Is(e, unix.ENOTDIR) || errors.Is(e, unix.EXDEV) {
		return ErrRecoveryRequired
	}
	return e
}

// openDrainDirectory opens the directory rel below dir, without blocking.
func openDrainDirectory(dir *os.File, rel string) (*os.File, error) {
	f, e := openDrainAt(dir, rel, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NONBLOCK)
	return f, drainLinkRefused(e)
}

// walkWorkspace is filepath.WalkDir(workspace, fn) by descriptor: the same
// lexical order, the same calls (the workspace first, a second call that
// reports a directory that cannot be read) and the same handling of SkipDir
// and SkipAll. The workspace is pinned once without following a final
// symlink; every other directory is opened below its parent's descriptor.
func walkWorkspace(workspace string, fn drainWalkFunc) error {
	fd, e := unix.Open(workspace, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if e != nil {
		e = fn(workspace, nil, nil, drainLinkRefused(&os.PathError{Op: "open", Path: workspace, Err: e}))
	} else {
		root := os.NewFile(uintptr(fd), workspace)
		defer root.Close()
		var info fs.FileInfo
		if info, e = root.Stat(); e != nil {
			e = fn(workspace, nil, nil, e)
		} else {
			e = walkDrainDirectory(workspace, fs.FileInfoToDirEntry(info), nil, func() (*os.File, error) { return root, nil }, fn)
		}
	}
	if e == filepath.SkipDir || e == filepath.SkipAll {
		return nil
	}
	return e
}

// walkDrainDirectory is filepath's walkDir: open is called only once fn
// accepted the directory, and its descriptor is closed when the directory
// is done.
func walkDrainDirectory(path string, d fs.DirEntry, parent *os.File, open func() (*os.File, error), fn drainWalkFunc) error {
	if e := fn(path, d, parent, nil); e != nil || !d.IsDir() {
		if e == filepath.SkipDir && d.IsDir() {
			e = nil
		}
		return e
	}
	dir, e := open()
	var entries []fs.DirEntry
	if e == nil {
		defer dir.Close()
		entries, e = dir.ReadDir(-1)
		slices.SortFunc(entries, func(a, b fs.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	}
	if e != nil {
		if e = fn(path, d, parent, e); e != nil {
			if e == filepath.SkipDir && d.IsDir() {
				e = nil
			}
			return e
		}
	}
	for _, entry := range entries {
		name := entry.Name()
		if e := walkDrainDirectory(filepath.Join(path, name), entry, dir, func() (*os.File, error) { return openDrainDirectory(dir, name) }, fn); e != nil {
			if e == filepath.SkipDir {
				break
			}
			return e
		}
	}
	return nil
}
