package hostruntime

// SEC-90 slice 3: the persistent-checkpoints journal held by descriptor.
//
// The checkpoint projection and every writer of the journal checked and
// listed the directory by path, opened each record by its full path, and
// created, read and fsynced records by path. A writer that read the
// projection and then wrote its intent or receipt could, after an exchange
// of the workspace or the journal with a symlink between the two
// (renameat2 RENAME_EXCHANGE), act in a directory other than the one it
// judged. A checkpointJournal pins the workspace once without following a
// final symlink and opens the journal beneath it with openat2 (no symlink or
// magic link in any component, never above the workspace), checked on its
// descriptor as the projection checked it by path (a directory of the
// helper's user, mode 0700). The projection, the record reads and the
// writes of one operation then all act relative to the same descriptor.
// There is no path fallback: without openat2 the journal refuses.
//
// Crash consistency is unchanged: every record read, exclusive create,
// directory fsync and replay barrier is the one the path form made, with the
// same durability label, so the durable-boundary matrices count the same
// operations.

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// checkpointJournalName is the journal's directory below the workspace.
const checkpointJournalName = "persistent-checkpoints"

// checkpointJournal is one workspace's persistent-checkpoints journal: the
// pinned workspace and, once it exists, the journal opened and checked
// below it.
type checkpointJournal struct {
	root *os.File
	dir  *os.File
}

// checkpointJournalOpenedHook is test-only: when set, it is called with
// every journal descriptor a checkpointJournal opens, so a test can move
// the opened journal away inside a product call. It is nil in production
// and never configured from the environment.
var checkpointJournalOpenedHook func(*os.File)

// openCheckpointJournal pins workspace and opens its journal below it. A
// missing journal (or workspace) is not an error: the journal is absent
// (exists reports false) until ensure creates it. Any other refusal of the
// workspace or the journal (a symlink, another object, a directory that is
// not private, a kernel without openat2) is ErrRecoveryRequired, as the
// projection's path check was.
func openCheckpointJournal(workspace string) (*checkpointJournal, error) {
	root, e := openJournalRoot(workspace)
	if os.IsNotExist(e) {
		return &checkpointJournal{}, nil
	}
	if e != nil {
		return nil, ErrRecoveryRequired
	}
	j := &checkpointJournal{root: root}
	if e = j.open(); e != nil && !os.IsNotExist(e) {
		root.Close()
		return nil, ErrRecoveryRequired
	}
	return j, nil
}

// openCheckpointJournalIn is openCheckpointJournal below a workspace the
// caller has already pinned (the retirement and disposal sessions' root).
// The journal keeps its own duplicate of root.
func openCheckpointJournalIn(root int, workspace string) (*checkpointJournal, error) {
	fd, e := dupJournalRoot(root)
	if e != nil {
		return nil, e
	}
	j := &checkpointJournal{root: os.NewFile(uintptr(fd), workspace)}
	if e = j.open(); e != nil && !os.IsNotExist(e) {
		j.root.Close()
		return nil, ErrRecoveryRequired
	}
	return j, nil
}

// open opens the journal below the pinned workspace.
func (j *checkpointJournal) open() error {
	d, e := openCheckpointJournalBeneath(j.root)
	if e != nil {
		return e
	}
	if checkpointJournalOpenedHook != nil {
		checkpointJournalOpenedHook(d)
	}
	j.dir = d
	return nil
}

// Close closes the journal and the pinned workspace.
func (j *checkpointJournal) Close() {
	if j == nil {
		return
	}
	if j.dir != nil {
		j.dir.Close()
		j.dir = nil
	}
	if j.root != nil {
		j.root.Close()
		j.root = nil
	}
}

// exists reports whether the journal directory exists.
func (j *checkpointJournal) exists() bool { return j.dir != nil }

// fd is the journal descriptor, -1 while it is absent (or for a nil
// journal).
func (j *checkpointJournal) fd() int {
	if j == nil || j.dir == nil {
		return -1
	}
	return int(j.dir.Fd())
}

// path is the journal's path, for error messages only.
func (j *checkpointJournal) path() string {
	if j.dir != nil {
		return j.dir.Name()
	}
	if j.root != nil {
		return filepath.Join(j.root.Name(), checkpointJournalName)
	}
	return checkpointJournalName
}

// missing is the error of a record operation on an absent journal: the
// ENOENT the path form got.
func (j *checkpointJournal) missing(name string) error {
	return &os.PathError{Op: "open", Path: filepath.Join(j.path(), name), Err: syscall.ENOENT}
}

// ensure is checkpointDirectory for the journal: it is created (mode 0700)
// below the pinned workspace if it does not exist, opened and checked
// below it, and the workspace entry is fsynced through the pinned
// descriptor, on every call as before. A journal that is already open must
// still be the directory at its name.
func (j *checkpointJournal) ensure() error {
	if j.root == nil {
		return &os.PathError{Op: "mkdir", Path: checkpointJournalName, Err: syscall.ENOENT}
	}
	if e := mkdirJournalAt(j.root, checkpointJournalName); e != nil && !os.IsExist(e) {
		return e
	}
	if j.dir == nil {
		if e := j.open(); e != nil {
			return e
		}
	} else if e := sameJournalEntry(j.root, checkpointJournalName, j.dir); e != nil {
		return e
	}
	return syncJournalDir(j.root)
}

// read is readJournalMode for the record name below the journal.
func (j *checkpointJournal) read(name string, durable bool) ([]byte, error) {
	b, e := j.readFile(name, durable)
	if e != nil || !durable {
		return b, e
	}
	if e = j.sync(); e != nil {
		return nil, e
	}
	return b, nil
}

// readFile is readJournalFile for the record name below the journal (no
// directory barrier).
func (j *checkpointJournal) readFile(name string, durable bool) ([]byte, error) {
	if j.dir == nil {
		return nil, j.missing(name)
	}
	return readJournalAt(j.dir, name, durable)
}

// cleanupData is readCheckpointCleanupData for the record name below the
// journal (no directory barrier).
func (j *checkpointJournal) cleanupData(name string) ([]byte, error) {
	if j.dir == nil {
		return nil, j.missing(name)
	}
	return readCheckpointCleanupDataAt(j.dir, name)
}

// cleanupFile is readCheckpointCleanupFile for the record name below the
// journal.
func (j *checkpointJournal) cleanupFile(name string) ([]byte, error) {
	raw, e := j.cleanupData(name)
	if e != nil {
		return nil, e
	}
	if e = j.sync(); e != nil {
		return nil, e
	}
	return raw, nil
}

// write is writeExclusive for the record name below the journal. On an
// absent journal the create fails as the path create did.
func (j *checkpointJournal) write(name string, value any) error {
	if j.dir == nil {
		if _, e := json.Marshal(value); e != nil {
			return e
		}
		return durableNamespace("create", "exclusive:"+name, func() error { return j.missing(name) })
	}
	return writeExclusiveAt(j.dir, name, value)
}

// writeColdExact is writeColdRecoveryExact for the record name below the
// journal: the journal ensured, an existing record accepted only with the
// same bytes (and made durable again), a new one written exclusively.
func (j *checkpointJournal) writeColdExact(name string, value any) error {
	raw, e := json.Marshal(value)
	if e != nil {
		return e
	}
	if e = j.ensure(); e != nil {
		return e
	}
	existing, e := j.cleanupFile(name)
	if e == nil {
		if !bytes.Equal(existing, raw) {
			return ErrRecoveryRequired
		}
		return nil
	}
	if !os.IsNotExist(e) {
		return e
	}
	return j.write(name, value)
}

// lstat is os.Lstat of the entry name below the journal: nil when it
// exists, the ENOENT of a missing entry or journal, or another error.
func (j *checkpointJournal) lstat(name string) error {
	if j.dir == nil {
		return j.missing(name)
	}
	_, e := lstatJournalAt(j.dir, name)
	return e
}

// names lists the journal, at most limit+1 names (the caller refuses more
// than limit). An absent journal lists nothing.
func (j *checkpointJournal) names(limit int) ([]string, error) {
	if j.dir == nil {
		return nil, nil
	}
	return listJournalAt(j.dir, limit+1)
}

// sync is syncDir of the journal through its descriptor.
func (j *checkpointJournal) sync() error {
	if j.dir == nil {
		return j.missing("")
	}
	return syncJournalDir(j.dir)
}

// readCheckpointCleanupDataAt is readCheckpointCleanupData for the record
// name below the directory descriptor dir: opened once without following
// and without blocking, the same checks on the descriptor, and the same
// record barrier.
func readCheckpointCleanupDataAt(dir *os.File, name string) ([]byte, error) {
	f, e := openJournalAt(dir, name, syscall.O_RDONLY|syscall.O_NONBLOCK)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	st, e := journalStat(f)
	if e != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Mode&0777 != 0600 || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 || st.Size < 1 || st.Size > checkpointCleanupMetadataLimit {
		return nil, ErrRecoveryRequired
	}
	raw, e := io.ReadAll(io.LimitReader(f, checkpointCleanupMetadataLimit+1))
	if e != nil {
		return nil, e
	}
	if e = durableSyncFile(f, "read:"+name); e != nil {
		return nil, e
	}
	return raw, nil
}

// checkpointJournalAbsent refuses (ErrRecoveryRequired) unless every record
// of names is absent from workspace's journal, each checked below the
// journal's descriptor; an absent journal holds none of them.
func checkpointJournalAbsent(workspace string, names ...string) error {
	j, e := openCheckpointJournal(workspace)
	if e != nil {
		return e
	}
	defer j.Close()
	for _, name := range names {
		if e = j.lstat(name); !os.IsNotExist(e) {
			return ErrRecoveryRequired
		}
	}
	return nil
}

// trusted checks the pinned workspace and the journal as openTrustedJournal
// does, on their descriptors: root-owned directories that are not group- or
// other-writable, the journal mode 0700. It returns the journal descriptor
// (owned by j). An absent journal is the ENOENT of a missing one.
func (j *checkpointJournal) trusted() (*os.File, error) {
	if j.dir == nil {
		return nil, j.missing("")
	}
	for _, f := range []*os.File{j.root, j.dir} {
		st, e := journalStat(f)
		if e != nil {
			return nil, e
		}
		if !journalTrustedDirectory(st) {
			return nil, errUntrustedNamespace
		}
	}
	st, e := journalStat(j.dir)
	if e != nil {
		return nil, e
	}
	if st.Mode&0o777 != 0o700 {
		return nil, ErrRecoveryRequired
	}
	return j.dir, nil
}

// readCheckpointRecord is readJournalMode for the record name of
// workspace's journal, read below the journal's descriptor (SEC-90 slice 3).
func readCheckpointRecord(workspace, name string, durable bool) ([]byte, error) {
	j, e := openCheckpointJournal(workspace)
	if e != nil {
		return nil, e
	}
	defer j.Close()
	return j.read(name, durable)
}

// workspaceEntriesAbsent reports whether none of names exists in workspace,
// each checked below the pinned workspace (SEC-90 slice 3). A missing
// workspace holds none of them.
func workspaceEntriesAbsent(workspace string, names ...string) bool {
	root, e := openJournalRoot(workspace)
	if os.IsNotExist(e) {
		return true
	}
	if e != nil {
		return false
	}
	defer root.Close()
	for _, name := range names {
		if _, e = lstatJournalAt(root, name); !os.IsNotExist(e) {
			return false
		}
	}
	return true
}
