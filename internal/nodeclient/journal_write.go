package nodeclient

// SEC-90: the agent's journal writers act below the journal descriptor.
//
// The journal writers used to check the state directory and a journal
// directory by path (ensureCommandInbox); a writer that then created its
// temporary file, renamed it and fsynced the directory by path would follow
// either directory if it were exchanged with a symlink between the check and
// the create (renameat2 RENAME_EXCHANGE), and publish its record in a copy
// outside the tree. ensureCommandJournal instead pins the state directory,
// creates and opens the journal below it (openat2, as the SEC-86 readers do)
// and makes the same checks on the descriptors; publishJournalRecordAt
// creates, writes, renames and fsyncs relative to the journal descriptor.
// There is no fallback to a path: without openat2 the writer refuses.
//
// Every barrier of these writers (and of the SEC-86 readers' repairs) is
// syncJournal, so the barrier-trace tests can see which object each fsync
// made durable, and in which order (SEC-90 slice 2).

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// journalSyncHook is test-only: when set, syncJournal calls it with the
// descriptor before the fsync, and a non-nil result replaces the fsync. It
// is nil in production and never configured from the environment.
var journalSyncHook func(*os.File) error

// syncJournal fsyncs a journal record or directory descriptor.
func syncJournal(f *os.File) error {
	if journalSyncHook != nil {
		if e := journalSyncHook(f); e != nil {
			return e
		}
	}
	return f.Sync()
}

// ensureCommandJournal creates and opens the journal name, a direct child
// of the state directory, by descriptor: the state directory pinned and
// checked, then ensureJournalBelow. The caller closes the journal.
func (c *Client) ensureCommandJournal(name string) (*os.File, error) {
	root, e := openStateRoot(c.cfg.StateDirectory)
	if e != nil {
		return nil, e
	}
	defer root.Close()
	return ensureJournalBelow(root, name)
}

// ensureJournalBelow creates the journal name (0700) below the pinned state
// directory, opens it beneath it and checks it on its descriptor, and makes
// the state directory's entry durable through the pinned descriptor on every
// call (a prior call may have created the journal and failed before that
// fsync).
func ensureJournalBelow(root *os.File, name string) (*os.File, error) {
	if e := mkdirJournalAt(root, name, 0o700); e != nil && !errors.Is(e, fs.ErrExist) {
		return nil, e
	}
	dir, e := openPrivateBeneath(root, name, errUnsafeCommandInbox)
	if e != nil {
		return nil, e
	}
	if e = syncJournal(root); e != nil {
		dir.Close()
		return nil, e
	}
	return dir, nil
}

// createPendingAt creates a fresh private temporary file ".pending-<random>"
// below the journal descriptor with O_EXCL, as os.CreateTemp names it, and
// returns its name and descriptor.
func createPendingAt(dir *os.File) (string, *os.File, error) {
	for range 10000 {
		var b [8]byte
		if _, e := rand.Read(b[:]); e != nil {
			return "", nil, e
		}
		name := ".pending-" + hex.EncodeToString(b[:])
		f, e := openJournalAt(dir, name, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL, 0o600)
		if errors.Is(e, fs.ErrExist) {
			continue
		}
		if e != nil {
			return "", nil, e
		}
		return name, f, nil
	}
	return "", nil, &os.PathError{Op: "createtemp", Path: filepath.Join(dir.Name(), ".pending-*"), Err: fs.ErrExist}
}

// publishJournalRecordAt replaces the record name below the journal
// descriptor with raw, with the writers' crash-consistency unchanged: a
// temporary file created below the descriptor, made mode 0600, written and
// fsynced, renamed over name below the descriptor, and the directory fsynced
// through it. The temporary name is removed (below the descriptor) on any
// failure; a crash leaves only a ".pending-" file, which the readers clean.
func publishJournalRecordAt(dir *os.File, name string, raw []byte) error {
	pending, f, e := createPendingAt(dir)
	if e != nil {
		return e
	}
	defer unlinkJournalAt(dir, pending)
	if e = f.Chmod(0o600); e != nil {
		f.Close()
		return e
	}
	if _, e = f.Write(raw); e != nil {
		f.Close()
		return e
	}
	if e = syncJournal(f); e != nil {
		f.Close()
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	if e = renameJournalAt(dir, pending, name); e != nil {
		return e
	}
	return syncJournal(dir)
}

// writeImmutableAt is the command inbox's create-once write below the
// journal descriptor (SEC-90 slice 2): the record name is created with
// O_EXCL (never through a symlink), written and fsynced, and the directory
// fsynced through the descriptor. An existing record must hold exactly data;
// it and the directory are fsynced again, since a prior call may have
// stopped before its barriers.
func writeImmutableAt(dir *os.File, name string, data []byte) error {
	f, e := openJournalAt(dir, name, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL, 0o600)
	if errors.Is(e, fs.ErrExist) {
		old, e := readCommandFileAt(dir, name)
		if e != nil {
			return e
		}
		if !bytes.Equal(old, data) {
			return errors.New("immutable command record conflict")
		}
		f, e = openJournalAt(dir, name, syscall.O_RDONLY|syscall.O_NONBLOCK, 0)
		if e != nil {
			return e
		}
		e = syncJournal(f)
		f.Close()
		if e != nil {
			return e
		}
		return syncJournal(dir)
	}
	if e != nil {
		return e
	}
	if _, e = f.Write(data); e != nil {
		f.Close()
		return e
	}
	if e = syncJournal(f); e != nil {
		f.Close()
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	return syncJournal(dir)
}
