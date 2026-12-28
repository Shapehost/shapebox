//go:build linux

package hostruntime

// SEC-86: journal directories opened by descriptor beneath a pinned root.
//
// A reader that checks a directory by path and then lists it and opens its
// records by path follows the directory if it is exchanged with a symlink
// between the check and the open (renameat2 RENAME_EXCHANGE): O_NOFOLLOW
// covers only the last component. These helpers open the root once without
// following a final symlink, open the journal directory below that
// descriptor with openat2 (no symlink or magic link in any component, never
// above the root), and check, list, open, unlink and fsync relative to the
// directory descriptor. An exchange after the open cannot redirect the
// reader: it keeps the directories it opened.
//
// openat2 exists since Linux 5.6; the supported hosts run 6.8
// (docs/supported-versions.md). A kernel without it fails the open (ENOSYS)
// and the reader refuses: there is no fallback to a path open.

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"

	"golang.org/x/sys/unix"
)

// journalResolve is the resolution of every open below a pinned root.
const journalResolve = unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS

// openJournalRoot opens root as a directory without following a final
// symlink and without blocking. The path above root resolves as before.
func openJournalRoot(root string) (*os.File, error) {
	fd, e := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, &os.PathError{Op: "open", Path: root, Err: e}
	}
	return os.NewFile(uintptr(fd), root), nil
}

// openJournalAt opens rel below dir with openat2 under journalResolve.
// O_NOFOLLOW and O_CLOEXEC are always added.
func openJournalAt(dir *os.File, rel string, flags int) (*os.File, error) {
	return createJournalAt(dir, rel, flags, 0)
}

// createJournalAt is openJournalAt with the creation mode of O_CREAT.
func createJournalAt(dir *os.File, rel string, flags int, mode uint64) (*os.File, error) {
	fd, e := unix.Openat2(int(dir.Fd()), rel, &unix.OpenHow{Flags: uint64(flags | unix.O_NOFOLLOW | unix.O_CLOEXEC), Mode: mode, Resolve: journalResolve})
	runtime.KeepAlive(dir)
	path := filepath.Join(dir.Name(), rel)
	if e != nil {
		return nil, &os.PathError{Op: "openat2", Path: path, Err: e}
	}
	return os.NewFile(uintptr(fd), path), nil
}

// openJournalBeneath opens the directory rel below dir, without blocking.
func openJournalBeneath(dir *os.File, rel string) (*os.File, error) {
	return openJournalAt(dir, rel, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NONBLOCK)
}

// journalLinkRefused reports the kernel's refusal of a directory that is not
// one: a symlink (ELOOP), another object (ENOTDIR) or a crossing out of the
// root (EXDEV).
func journalLinkRefused(e error) bool {
	return errors.Is(e, unix.ELOOP) || errors.Is(e, unix.ENOTDIR) || errors.Is(e, unix.EXDEV)
}

// journalStat is fstat of an open descriptor.
func journalStat(f *os.File) (unix.Stat_t, error) {
	var st unix.Stat_t
	e := unix.Fstat(int(f.Fd()), &st)
	runtime.KeepAlive(f)
	return st, e
}

// journalTrustedDirectory is trusted's rule for one directory, checked on
// its descriptor: a root-owned directory that is not group- or
// other-writable.
func journalTrustedDirectory(st unix.Stat_t) bool {
	return st.Mode&unix.S_IFMT == unix.S_IFDIR && st.Uid == 0 && st.Mode&0o022 == 0
}

// journalPrivateDirectory is the rule of a private journal directory: owned
// by the current user, mode 0700.
func journalPrivateDirectory(st unix.Stat_t) bool {
	return st.Mode&unix.S_IFMT == unix.S_IFDIR && st.Mode&0o777 == 0o700 && st.Uid == uint32(os.Geteuid())
}

// openTrustedRoot pins root and checks it as trusted checks one component.
// A symlink or other object where the directory belongs is trusted's
// refusal.
func openTrustedRoot(root string) (*os.File, error) {
	r, e := openJournalRoot(root)
	if journalLinkRefused(e) {
		return nil, errUntrustedNamespace
	}
	if e != nil {
		return nil, e
	}
	st, e := journalStat(r)
	if e == nil && !journalTrustedDirectory(st) {
		e = errUntrustedNamespace
	}
	if e != nil {
		r.Close()
		return nil, e
	}
	return r, nil
}

// openTrustedBeneath opens the journal directory name below the pinned root
// and checks it as trusted does, and its mode (0700) as the guest exec and
// guest file journals require.
func openTrustedBeneath(root *os.File, name string) (*os.File, error) {
	d, e := openJournalBeneath(root, name)
	if journalLinkRefused(e) {
		return nil, errUntrustedNamespace
	}
	if e != nil {
		return nil, e
	}
	st, e := journalStat(d)
	if e == nil && !journalTrustedDirectory(st) {
		e = errUntrustedNamespace
	} else if e == nil && st.Mode&0o777 != 0o700 {
		e = ErrRecoveryRequired
	}
	if e != nil {
		d.Close()
		return nil, e
	}
	return d, nil
}

// openTrustedJournal opens the journal directory name beneath the pinned
// root, both checked on their descriptors.
func openTrustedJournal(root, name string) (*os.File, error) {
	r, e := openTrustedRoot(root)
	if e != nil {
		return nil, e
	}
	defer r.Close()
	return openTrustedBeneath(r, name)
}

// createTrustedJournalAt creates the journal directory name and returns its
// descriptor, for the journal's writers (SEC-90). The workspace must be
// trusted (every component, by path); it is then pinned, the journal
// directory is created and checked below that descriptor, and the workspace
// entry is made durable through it. Every record the writer then creates,
// reads, unlinks or fsyncs is relative to the returned descriptor, so an
// exchange of the workspace or the journal after this call cannot redirect
// it. The caller closes the descriptor.
func createTrustedJournalAt(workspace, name string) (*os.File, error) {
	if e := trusted(workspace, true); e != nil {
		return nil, e
	}
	root, e := openTrustedRoot(workspace)
	if e != nil {
		return nil, e
	}
	defer root.Close()
	return createTrustedBeneath(root, name)
}

// createTrustedBeneath is createTrustedJournalAt below a workspace already
// pinned (SEC-90 slice 4: the guest exec retirement creates the guest exec
// journal below the workspace it pinned for its state). The pinned
// workspace is checked on its descriptor, the journal directory is created
// and checked below it, and the workspace entry is made durable through it.
func createTrustedBeneath(root *os.File, name string) (*os.File, error) {
	st, e := journalStat(root)
	if e != nil {
		return nil, e
	}
	if !journalTrustedDirectory(st) {
		return nil, errUntrustedNamespace
	}
	e = unix.Mkdirat(int(root.Fd()), name, 0o700)
	runtime.KeepAlive(root)
	if e != nil && !errors.Is(e, unix.EEXIST) {
		return nil, &os.PathError{Op: "mkdirat", Path: filepath.Join(root.Name(), name), Err: e}
	}
	dir, e := openTrustedBeneath(root, name)
	if e != nil {
		return nil, e
	}
	if e = syncJournalDir(root); e != nil {
		dir.Close()
		return nil, e
	}
	return dir, nil
}

// journalFleetDirectory is entries' rule of the fleet directory and its
// parent (SEC-85), on a stat result: a directory of the current user that is
// not group- or other-writable.
func journalFleetDirectory(st unix.Stat_t) bool {
	return st.Mode&unix.S_IFMT == unix.S_IFDIR && st.Mode&0o022 == 0 && st.Uid == uint32(os.Geteuid())
}

// journalRecordStat is journalRecordFile on a stat result.
func journalRecordStat(st unix.Stat_t) bool {
	return st.Mode&unix.S_IFMT == unix.S_IFREG && st.Mode&0o777 == 0o600 && st.Size <= 65536 && st.Uid == uint32(os.Geteuid())
}

// readJournalAt is readJournalFile for the record name below the directory
// descriptor dir: checked without following, opened once without following
// and without blocking, and refused unless the descriptor is the inode the
// check saw.
func readJournalAt(dir *os.File, name string, durable bool) ([]byte, error) {
	var s unix.Stat_t
	e := unix.Fstatat(int(dir.Fd()), name, &s, unix.AT_SYMLINK_NOFOLLOW)
	runtime.KeepAlive(dir)
	if e != nil {
		return nil, &os.PathError{Op: "fstatat", Path: filepath.Join(dir.Name(), name), Err: e}
	}
	if !journalRecordStat(s) {
		return nil, ErrRecoveryRequired
	}
	f, e := openJournalAt(dir, name, unix.O_RDONLY|unix.O_NONBLOCK)
	if errors.Is(e, unix.ELOOP) {
		return nil, ErrRecoveryRequired
	}
	if e != nil {
		return nil, e
	}
	defer f.Close()
	opened, e := journalStat(f)
	if e != nil {
		return nil, e
	}
	if opened.Dev != s.Dev || opened.Ino != s.Ino || !journalRecordStat(opened) {
		return nil, ErrRecoveryRequired
	}
	b, e := io.ReadAll(io.LimitReader(f, 65537))
	if e != nil {
		return nil, e
	}
	if len(b) > 65536 {
		return nil, ErrRecoveryRequired
	}
	if !durable {
		return b, nil
	}
	if e = durableSyncFile(f, "read:"+name); e != nil {
		return nil, e
	}
	return b, nil
}

// syncJournalDir is syncDir on an open directory descriptor.
func syncJournalDir(dir *os.File) error {
	return durableSyncDirFile(dir, "dir:"+filepath.Base(dir.Name()))
}

// writeExclusiveAt is writeExclusive for the record name below the directory
// descriptor dir.
func writeExclusiveAt(dir *os.File, name string, value any) error {
	return writeExclusivePinnedAt(dir, name, value, nil)
}

// When requested, retain the identity of the written file across directory sync.
func writeExclusivePinnedAt(dir *os.File, name string, value any, stamp *unix.Stat_t) error {
	b, e := json.Marshal(value)
	if e != nil {
		return e
	}
	var f *os.File
	e = durableNamespace("create", "exclusive:"+name, func() error {
		var err error
		f, err = createJournalAt(dir, name, unix.O_CREAT|unix.O_EXCL|unix.O_WRONLY, 0o600)
		return err
	})
	if e != nil {
		if f != nil {
			f.Close()
		}
		return e
	}
	poison := func(e error) error {
		if te := durableTruncate(f, 0, "poison:"+name); te != nil {
			e = errors.Join(e, te, durableNamespace("unlink", "poison:"+name, func() error { return unlinkJournalAt(dir, name) }))
		}
		f.Close()
		return e
	}
	if _, e = durableWriter(f, "exclusive:"+name).Write(b); e != nil {
		return poison(e)
	}
	if e = durableSyncFile(f, "exclusive:"+name); e != nil {
		return poison(e)
	}
	if stamp != nil {
		*stamp, e = journalStat(f)
		if e != nil || !journalRecordStat(*stamp) || stamp.Nlink != 1 || stamp.Mode&07777 != 0600 {
			return poison(ErrRecoveryRequired)
		}
	}
	if e = f.Close(); e != nil {
		return e
	}
	return syncJournalDir(dir)
}

// unlinkJournalAt removes the record name below the directory descriptor.
func unlinkJournalAt(dir *os.File, name string) error {
	e := unix.Unlinkat(int(dir.Fd()), name, 0)
	runtime.KeepAlive(dir)
	if e != nil {
		return &os.PathError{Op: "unlinkat", Path: filepath.Join(dir.Name(), name), Err: e}
	}
	return nil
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

// openCheckpointJournalBeneath opens the persistent-checkpoints journal
// below the pinned workspace and checks it on its descriptor as the
// projection checked it by path: a directory of the current user, mode
// 0700 (SEC-90 slice 3). A missing journal is returned as is
// (os.IsNotExist); a symlink, another object or a failing directory is
// ErrRecoveryRequired.
func openCheckpointJournalBeneath(root *os.File) (*os.File, error) {
	return openPrivateJournalBeneath(root, checkpointJournalName)
}

// openPrivateJournalBeneath opens the journal directory name below the
// pinned root and checks it on its descriptor as a private journal: a
// directory of the current user, mode 0700. A missing journal is returned
// as is (os.IsNotExist); a symlink, another object or a failing directory
// is ErrRecoveryRequired.
func openPrivateJournalBeneath(root *os.File, name string) (*os.File, error) {
	d, e := openJournalBeneath(root, name)
	if journalLinkRefused(e) {
		return nil, ErrRecoveryRequired
	}
	if e != nil {
		return nil, e
	}
	st, e := journalStat(d)
	if e == nil && !journalPrivateDirectory(st) {
		e = ErrRecoveryRequired
	}
	if e != nil {
		d.Close()
		return nil, e
	}
	return d, nil
}

// dupJournalRoot duplicates a pinned root descriptor (close-on-exec).
func dupJournalRoot(fd int) (int, error) {
	return unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
}

// mkdirJournalAt creates the directory name (mode 0700) below the
// directory descriptor.
func mkdirJournalAt(dir *os.File, name string) error {
	e := unix.Mkdirat(int(dir.Fd()), name, 0o700)
	runtime.KeepAlive(dir)
	if e != nil {
		return &os.PathError{Op: "mkdirat", Path: filepath.Join(dir.Name(), name), Err: e}
	}
	return nil
}

// sameJournalEntry refuses unless the entry name below dir is the open
// directory held (ErrRecoveryRequired otherwise).
func sameJournalEntry(dir *os.File, name string, held *os.File) error {
	named, e := lstatJournalAt(dir, name)
	if e != nil {
		return ErrRecoveryRequired
	}
	st, e := journalStat(held)
	if e != nil || st.Dev != named.Dev || st.Ino != named.Ino {
		return ErrRecoveryRequired
	}
	return nil
}

// listJournalAt lists at most n names of the directory descriptor dir,
// from its start, through a fresh descriptor of the same directory, so the
// held descriptor's offset is never moved. An empty directory lists
// nothing.
func listJournalAt(dir *os.File, n int) ([]string, error) {
	d, e := openJournalAt(dir, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NONBLOCK)
	if e != nil {
		return nil, e
	}
	defer d.Close()
	names, e := d.Readdirnames(n)
	if e == io.EOF {
		e = nil
	}
	return names, e
}

// renameJournalAt is os.Rename of from over to, both below the directory
// descriptor (renameat: an existing to is replaced, as rename(2) does).
func renameJournalAt(dir *os.File, from, to string) error {
	e := unix.Renameat(int(dir.Fd()), from, int(dir.Fd()), to)
	runtime.KeepAlive(dir)
	if e != nil {
		return &os.LinkError{Op: "renameat", Old: filepath.Join(dir.Name(), from), New: filepath.Join(dir.Name(), to), Err: e}
	}
	return nil
}
