//go:build linux

package nodeclient

// SEC-86: the agent's journal directories opened by descriptor beneath the
// pinned state directory.
//
// The SEC-65 and SEC-80 checks of the state directory and a journal
// directory were made by path (commandDirectorySafe, now test-only); a
// reader that then lists the journal and opens its records by path follows
// either directory if it is exchanged with a symlink between the check and
// the open (renameat2 RENAME_EXCHANGE). The readers below instead open the
// state directory once without following a final symlink, open the journal
// below it with openat2 (no symlink or magic link in any component, never above
// the state directory), make the same checks on the descriptors, and list,
// read, unlink and fsync relative to the journal descriptor.
//
// openat2 exists since Linux 5.6; the supported hosts run 6.8
// (docs/supported-versions.md). A kernel without it fails the open (ENOSYS)
// and the reader refuses: there is no fallback to a path open.

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"

	"github.com/shapehost/shapebox/internal/fsidentity"
	"golang.org/x/sys/unix"
)

const journalResolve = unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS

// journalLinkRefused reports the kernel's refusal of a directory that is not
// one: a symlink (ELOOP), another object (ENOTDIR) or a crossing out of the
// root (EXDEV).
func journalLinkRefused(e error) bool {
	return errors.Is(e, unix.ELOOP) || errors.Is(e, unix.ENOTDIR) || errors.Is(e, unix.EXDEV)
}

// openJournalAt opens rel below dir with openat2 under journalResolve, with
// the creation mode of O_CREAT. O_NOFOLLOW and O_CLOEXEC are always added.
func openJournalAt(dir *os.File, rel string, flags int, mode uint32) (*os.File, error) {
	fd, e := unix.Openat2(int(dir.Fd()), rel, &unix.OpenHow{Flags: uint64(flags | unix.O_NOFOLLOW | unix.O_CLOEXEC), Mode: uint64(mode), Resolve: journalResolve})
	runtime.KeepAlive(dir)
	path := filepath.Join(dir.Name(), rel)
	if e != nil {
		return nil, &os.PathError{Op: "openat2", Path: path, Err: e}
	}
	return os.NewFile(uintptr(fd), path), nil
}

// openStateRoot opens the state directory without following a final symlink
// and checks it on its descriptor: a directory owned by the current user. A symlink or another object is
// errUnsafeStateDirectory; any other error (a missing directory) is returned
// as is.
func openStateRoot(state string) (*os.File, error) {
	fd, e := unix.Open(state, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if journalLinkRefused(e) {
		return nil, errUnsafeStateDirectory
	}
	if e != nil {
		return nil, &os.PathError{Op: "open", Path: state, Err: e}
	}
	root := os.NewFile(uintptr(fd), state)
	st, e := journalStat(root)
	if e == nil && (st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != uint32(os.Geteuid())) {
		e = errUnsafeStateDirectory
	}
	if e != nil {
		root.Close()
		return nil, e
	}
	return root, nil
}

// ownsExecRoot checks the opened directory and the original lifetime lock
// without reacquiring it. A pathname replacement cannot inherit either pin.
func (c *Client) ownsExecRoot(root *os.File) bool {
	info, err := root.Stat()
	if err != nil || c.stateRootAtOpen == nil || !os.SameFile(info, c.stateRootAtOpen) || info.Mode().Perm()&0o077 != 0 {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.lock == nil {
		return false
	}
	held, err := journalStat(c.lock)
	if err != nil || held.Mode != unix.S_IFREG|0o600 || held.Size != 0 || held.Nlink != 1 || int(held.Uid) != os.Geteuid() {
		return false
	}
	named, err := lstatJournalAt(root, "lock")
	return err == nil && named.Dev == held.Dev && named.Ino == held.Ino &&
		fsidentity.ExclusiveFlockHeld(int(c.lock.Fd()), held.Ino)
}

// openPrivateBeneath opens the journal directory name below the pinned
// state directory and checks it on its descriptor: a directory of the
// current user with mode 0700. unsafe is the refusal of a symlink, another
// object or a directory that fails the check; any other error (a missing
// directory) is returned as is.
func openPrivateBeneath(root *os.File, name string, unsafe error) (*os.File, error) {
	dir, e := openJournalAt(root, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NONBLOCK, 0)
	if journalLinkRefused(e) {
		return nil, unsafe
	}
	if e != nil {
		return nil, e
	}
	st, e := journalStat(dir)
	if e == nil && (st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Mode&0o777 != 0o700 || st.Uid != uint32(os.Geteuid())) {
		e = unsafe
	}
	if e != nil {
		dir.Close()
		return nil, e
	}
	if journalOpenedHook != nil {
		journalOpenedHook(dir)
	}
	return dir, nil
}

// journalOpenedHook is test-only: when set, openPrivateBeneath calls it with
// every journal descriptor it returns, so a test can move the opened journal
// away and put another directory (or nothing) at its path before the caller
// acts below the descriptor (SEC-90 slice 2). It is nil in production and
// never configured from the environment.
var journalOpenedHook func(*os.File)

// openCommandJournal opens the journal directory path, a direct child of
// the state directory, by descriptor: the state directory pinned and
// checked, then the journal opened and checked beneath it. A missing state
// or journal directory is returned as is (os.IsNotExist).
func openCommandJournal(path string) (*os.File, error) {
	root, e := openStateRoot(filepath.Dir(path))
	if e != nil {
		return nil, e
	}
	defer root.Close()
	return openPrivateBeneath(root, filepath.Base(path), errUnsafeCommandInbox)
}

// journalStat is fstat of an open descriptor.
func journalStat(f *os.File) (unix.Stat_t, error) {
	var st unix.Stat_t
	e := unix.Fstat(int(f.Fd()), &st)
	runtime.KeepAlive(f)
	return st, e
}

// lstatJournalAt is os.Lstat of the entry name below the directory
// descriptor.
func lstatJournalAt(dir *os.File, name string) (unix.Stat_t, error) {
	var st unix.Stat_t
	e := unix.Fstatat(int(dir.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW)
	runtime.KeepAlive(dir)
	if e != nil {
		return st, &os.PathError{Op: "fstatat", Path: filepath.Join(dir.Name(), name), Err: e}
	}
	return st, nil
}

// unlinkJournalAt removes the entry name below the directory descriptor.
func unlinkJournalAt(dir *os.File, name string) error {
	e := unix.Unlinkat(int(dir.Fd()), name, 0)
	runtime.KeepAlive(dir)
	if e != nil {
		return &os.PathError{Op: "unlinkat", Path: filepath.Join(dir.Name(), name), Err: e}
	}
	return nil
}

// mkdirJournalAt creates the directory name below the directory descriptor.
func mkdirJournalAt(dir *os.File, name string, mode uint32) error {
	e := unix.Mkdirat(int(dir.Fd()), name, mode)
	runtime.KeepAlive(dir)
	if e != nil {
		return &os.PathError{Op: "mkdirat", Path: filepath.Join(dir.Name(), name), Err: e}
	}
	return nil
}

// linkJournalAt links the entry from to to, both below the directory
// descriptor; renameJournalAt renames it over to.
func linkJournalAt(dir *os.File, from, to string) error {
	e := unix.Linkat(int(dir.Fd()), from, int(dir.Fd()), to, 0)
	runtime.KeepAlive(dir)
	if e != nil {
		return &os.LinkError{Op: "linkat", Old: filepath.Join(dir.Name(), from), New: filepath.Join(dir.Name(), to), Err: e}
	}
	return nil
}

func renameJournalAt(dir *os.File, from, to string) error {
	e := unix.Renameat(int(dir.Fd()), from, int(dir.Fd()), to)
	runtime.KeepAlive(dir)
	if e != nil {
		return &os.LinkError{Op: "renameat", Old: filepath.Join(dir.Name(), from), New: filepath.Join(dir.Name(), to), Err: e}
	}
	return nil
}
