package hostruntime

// SEC-90 slice 5c: the shutdown journal held by descriptor.
//
// recordShutdown (the intent StopAuthorized and the checkpoint stops write
// before the guest shutdown, and the request and fallback records the
// shutdown backend writes through it) created <workspace>/persistent-shutdown
// by path, checked it by path (lstat), fsynced the workspace by path, and
// read and created its records by their full paths. The drain's shutdown
// history reader (verifyCompletedShutdownHistory) checked the journal by
// path (trusted), listed it and read each record by its full path, then
// checked and read each start's stopped terminal (persistent or
// persistent-checkpoints) by path. After an exchange of the workspace or a
// journal with a symlink between the check and the open (renameat2
// RENAME_EXCHANGE), the writer would publish into, and the reader trust, a
// directory other than the one it checked.
//
// The writer now pins the workspace once (a duplicate of the descriptor
// whose owner lock the manager holds, or one opened without following a
// final symlink: pinPersistentWorkspace), creates the journal below it
// (mkdirat), opens it with openat2 (no symlink or magic link in any
// component, never above the workspace), checks it on its descriptor as the
// path form checked it (a directory of the helper's user, mode bits 0700),
// fsyncs the workspace through the pinned descriptor, and reads and creates
// its record below the journal descriptor. The reader checks the ancestors
// above the workspace by path as trusted did (nothing below them is opened
// by path), pins the workspace without following a final symlink, checks it
// and each journal it opens below it on their descriptors with trusted's
// rule, and lists and reads below them. There is no path fallback: without
// openat2 the journal refuses.
//
// Crash consistency is unchanged: the same directories are fsynced and the
// same records read durably and created with O_EXCL, in the same order and
// with the same durability labels.

import (
	"os"
	"path/filepath"
)

// persistentShutdownFamily is the shutdown journal below a workspace: each
// start's intent, request and fallback records (recordShutdown writes no
// other phase; the absence probes also refuse a legacy complete record).
const persistentShutdownFamily = "persistent-shutdown"

// persistentShutdownEntries bounds the drain's listing of the shutdown
// journal (it refuses more), persistentShutdownStarts the starts it holds.
const (
	persistentShutdownEntries = 2048
	persistentShutdownStarts  = 1024
)

// shutdownJournal creates the shutdown journal below the workspace pinned
// from the owner lock (by path when the manager holds none), opens it,
// checks it on its descriptor and makes the workspace entry durable through
// the pinned descriptor, as recordShutdown's path form did. A journal that
// cannot be opened or fails its check is ErrRecoveryRequired, as the path
// form's lstat check answered.
func (m *PersistentManager) shutdownJournal() (*os.File, error) {
	root, e := pinPersistentWorkspace(m.lock, m.p.Workspace)
	if e != nil {
		return nil, e
	}
	defer root.Close()
	if e = mkdirJournalAt(root, persistentShutdownFamily); e != nil && !os.IsExist(e) {
		return nil, e
	}
	dir, e := openPersistentJournal(root, persistentShutdownFamily)
	if e != nil {
		return nil, ErrRecoveryRequired
	}
	if e = syncJournalDir(root); e != nil {
		dir.Close()
		return nil, e
	}
	return dir, nil
}

// pinShutdownDrainWorkspace is the drain's pin of a workspace it holds no
// lock for: the ancestors above it are checked by path as trusted checked
// them (a relative workspace is trusted's refusal), and the workspace is
// opened, cleaned so that no trailing slash follows a final symlink, without
// following a final symlink and checked on its descriptor with trusted's
// rule. A symlink or another object at the workspace is trusted's refusal
// (errUntrustedNamespace); a missing workspace is returned as is.
func pinShutdownDrainWorkspace(workspace string) (*os.File, error) {
	clean := filepath.Clean(workspace)
	if e := trusted(filepath.Dir(clean), true); e != nil {
		return nil, e
	}
	root, e := openJournalRoot(clean)
	if journalLinkRefused(e) {
		return nil, errUntrustedNamespace
	}
	if e != nil {
		return nil, e
	}
	if e = checkShutdownDrainDirectory(root); e != nil {
		return nil, e
	}
	return root, nil
}

// openShutdownDrainJournal opens the journal name below the pinned
// workspace and checks it on its descriptor with trusted's rule (a
// root-owned directory that is not group- or other-writable), as the
// drain's path form checked it. A symlink or another object is trusted's
// refusal; a missing journal is returned as is (os.IsNotExist).
func openShutdownDrainJournal(root *os.File, name string) (*os.File, error) {
	d, e := openJournalBeneath(root, name)
	if journalLinkRefused(e) {
		return nil, errUntrustedNamespace
	}
	if e != nil {
		return nil, e
	}
	if e = checkShutdownDrainDirectory(d); e != nil {
		return nil, e
	}
	return d, nil
}

// checkShutdownDrainDirectory checks an opened directory with trusted's
// rule for one component and closes it on a refusal.
func checkShutdownDrainDirectory(d *os.File) error {
	if persistentJournalOpenedHook != nil {
		persistentJournalOpenedHook(d)
	}
	st, e := journalStat(d)
	if e == nil && !journalTrustedDirectory(st) {
		e = errUntrustedNamespace
	}
	if e != nil {
		d.Close()
		return e
	}
	return nil
}

// Owner-loss recovery cannot bind a stop grant or reproduce shutdown
// evidence. Any phase for this start, even a partial write or the legacy
// complete marker, excludes that path. Other starts share this workspace.
func requireNoShutdownForRecovery(lock *os.File, id string) error {
	dir, err := openPersistentJournalIfExists(lock, persistentShutdownFamily)
	if err != nil || dir == nil {
		return err
	}
	defer dir.Close()
	for _, phase := range []string{"intent", "request", "fallback", "complete"} {
		if _, err := lstatJournalAt(dir, id+"."+phase+".json"); !os.IsNotExist(err) {
			return ErrRecoveryRequired
		}
	}
	return nil
}
