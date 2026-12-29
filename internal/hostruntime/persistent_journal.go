package hostruntime

// SEC-90 slice 5b: the persistent lifecycle journal and the deletion
// receipts held by descriptor.
//
// Start, Restart, the stop (stopLocked, failedCleanStart), the lifecycle
// history reader, Delete, the retained count, the restart deletion check and
// the fleet's replay of deletion receipts checked <workspace>/persistent and
// <workspace>/persistent-deletions by path (lstat), listed them, read each
// record by its full path, and created the journals, their records and
// barriers by path. After an exchange of the workspace or a journal with a
// symlink between the check and the open (renameat2 RENAME_EXCHANGE), a
// reader would trust, and a writer would publish into, a directory other
// than the one it checked. Each operation now pins the workspace once (a
// duplicate of the descriptor whose owner lock it holds, or one opened
// without following a final symlink), checks it on that descriptor with
// trusted's rule for one component (root-owned, not group- or
// other-writable: validateProfile checked every component of the workspace
// so when the manager was made), creates the journal below it (mkdirat),
// opens the journal with openat2 (no symlink or magic link in any component,
// never above the workspace), checks it on its descriptor as the path forms
// checked it (a directory of the helper's user, mode 0700), and lists,
// reads, creates and fsyncs relative to that descriptor. A writer keeps the
// journal it judged: Start and Restart write their records below the
// descriptor their history read, and Delete its intent and receipt below the
// one it checked. There is no path fallback: without openat2 the journal
// refuses.
//
// Crash consistency is unchanged: the same records are created with O_EXCL,
// read and fsynced, and the same directories fsynced, in the same order and
// with the same durability labels.

import (
	"os"
	"path/filepath"
	"syscall"
)

// persistentJournalName is the lifecycle journal below a workspace: each
// start's intent, started, stop-intent and stopped records.
const persistentJournalName = "persistent"

// persistentJournalEntries bounds the lifecycle journal (the history reader
// refuses more), persistentDeletionEntries the deletion journal.
const (
	persistentJournalEntries  = 4096
	persistentDeletionEntries = 2048
)

// persistentJournalOpenedHook is test-only: when set, it is called with the
// pinned workspace and with every journal descriptor the lifecycle and
// deletion journals open, before their checks, so a test can move the opened
// directory away inside a product call. It is nil in production and never
// configured from the environment.
var persistentJournalOpenedHook func(*os.File)

// persistentWorkspaceLockedHook is test-only: when set, it is called after
// an operation holds the owner lock of its workspace and before it pins the
// descriptor it locked (pinPersistentWorkspace), so a test can move the
// locked workspace away inside the call. It is nil in production and never
// configured from the environment.
var persistentWorkspaceLockedHook func()

// pinPersistentWorkspace returns a descriptor of the workspace, checked on
// that descriptor: a duplicate of lock (the workspace descriptor whose owner
// lock the caller holds) or, when lock is nil, the workspace opened without
// following a final symlink. A missing workspace is returned as is
// (os.IsNotExist); a workspace that is a symlink or not a directory is
// ErrRecoveryRequired.
func pinPersistentWorkspace(lock *os.File, workspace string) (*os.File, error) {
	var root *os.File
	if lock != nil {
		if persistentWorkspaceLockedHook != nil {
			persistentWorkspaceLockedHook()
		}
		fd, e := dupJournalRoot(int(lock.Fd()))
		if e != nil {
			return nil, e
		}
		root = os.NewFile(uintptr(fd), workspace)
	} else {
		r, e := openJournalRoot(workspace)
		if journalLinkRefused(e) {
			return nil, ErrRecoveryRequired
		}
		if e != nil {
			return nil, e
		}
		root = r
	}
	if persistentJournalOpenedHook != nil {
		persistentJournalOpenedHook(root)
	}
	st, e := journalStat(root)
	if e == nil && !journalTrustedDirectory(st) {
		e = errUntrustedNamespace
	}
	if e != nil {
		root.Close()
		return nil, e
	}
	return root, nil
}

// openPersistentJournal opens the journal name below the pinned workspace,
// checked on its descriptor as a private journal: a directory of the
// helper's user, mode 0700. A missing journal is returned as is
// (os.IsNotExist); a symlink, another object or a failing directory is
// ErrRecoveryRequired.
func openPersistentJournal(root *os.File, name string) (*os.File, error) {
	d, e := openJournalBeneath(root, name)
	if journalLinkRefused(e) {
		return nil, ErrRecoveryRequired
	}
	if e != nil {
		return nil, e
	}
	if persistentJournalOpenedHook != nil {
		persistentJournalOpenedHook(d)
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

// openPersistentJournalIfExists is openPersistentJournal for the readers
// that treat a missing journal as an empty one: it returns nil (and no
// error) for a missing journal, and ErrRecoveryRequired for any other
// refusal, as their path check (lstat, then the directory's type, mode and
// owner) did.
func openPersistentJournalIfExists(root *os.File, name string) (*os.File, error) {
	d, e := openPersistentJournal(root, name)
	if os.IsNotExist(e) {
		return nil, nil
	}
	if e != nil {
		return nil, ErrRecoveryRequired
	}
	return d, nil
}

// openHistoryJournal pins the workspace and a private snapshot, export or
// restart journal below it. Like the fleet reader, these scans also run
// under the workspace owner's uid. A missing workspace or journal means
// empty history. On success the caller closes both descriptors.
func openHistoryJournal(workspace, family string) (root, dir *os.File, err error) {
	if filepath.Clean(workspace) != workspace {
		return nil, nil, ErrRecoveryRequired
	}
	root, err = openJournalRoot(workspace)
	if os.IsNotExist(err) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, ErrRecoveryRequired
	}
	if checkFleetPin(root) != nil {
		root.Close()
		return nil, nil, ErrRecoveryRequired
	}
	dir, err = openPrivateJournalBeneath(root, family)
	if err != nil {
		root.Close()
		if os.IsNotExist(err) {
			return nil, nil, nil
		}
		return nil, nil, ErrRecoveryRequired
	}
	return root, dir, nil
}

// ensurePersistentJournal creates the journal name below the pinned
// workspace if it does not exist and returns it opened and checked below
// it. held is the journal the caller already opened (nil if it was
// missing): it must still be the directory at its name, and is returned.
// The caller makes the workspace entry durable.
func ensurePersistentJournal(root *os.File, name string, held *os.File) (*os.File, error) {
	if e := mkdirJournalAt(root, name); e != nil && !os.IsExist(e) {
		return nil, e
	}
	if held != nil {
		if e := sameJournalEntry(root, name, held); e != nil {
			return nil, e
		}
		return held, nil
	}
	return openPersistentJournal(root, name)
}

// readJournalModeAt is readJournalMode for the record name below the
// directory descriptor: with durable set, the record's data and then the
// directory are fsynced, with readJournalMode's labels.
func readJournalModeAt(dir *os.File, name string, durable bool) ([]byte, error) {
	b, e := readJournalAt(dir, name, durable)
	if e != nil || !durable {
		return b, e
	}
	if e = syncJournalDir(dir); e != nil {
		return nil, e
	}
	return b, nil
}

// missingPersistentJournal is the error of a record write into a missing
// journal: the ENOENT the path form's create got.
func missingPersistentJournal(workspace, name string) error {
	return &os.PathError{Op: "open", Path: filepath.Join(workspace, persistentJournalName, name), Err: syscall.ENOENT}
}

// readPersistentDeletionReceipt reads the deletion receipt of id below the
// workspace's deletion journal (the fleet's replay), durably as
// readJournalMode did: a missing workspace, journal or receipt is returned
// as is (os.IsNotExist).
func readPersistentDeletionReceipt(workspace, id string) ([]byte, error) {
	root, e := pinPersistentWorkspace(nil, workspace)
	if e != nil {
		return nil, e
	}
	defer root.Close()
	dir, e := openPersistentJournal(root, persistentDeletionFamily)
	if e != nil {
		return nil, e
	}
	defer dir.Close()
	return readJournalModeAt(dir, id+".receipt.json", true)
}
