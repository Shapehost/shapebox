package nodeclient

// SEC-90: the agent's journal writers act below the journal descriptor.
//
// ensureCommandInbox and commandDirectorySafe check the state directory and
// a journal directory by path; a writer that then created its temporary
// file, renamed it and fsynced the directory by path would follow either
// directory if it were exchanged with a symlink between the check and the
// create (renameat2 RENAME_EXCHANGE), and publish its record in a copy
// outside the tree. ensureCommandJournal instead pins the state directory,
// creates and opens the journal below it (openat2, as the SEC-86 readers do)
// and makes the same checks on the descriptors; publishJournalRecordAt
// creates, writes, renames and fsyncs relative to the journal descriptor.
// There is no fallback to a path: without openat2 the writer refuses.

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// ensureCommandJournal is ensureCommandInbox for the journal name, a direct
// child of the state directory, by descriptor: the state directory pinned
// and checked, the journal created (0700) and opened beneath it and checked
// on its descriptor, and the state directory's entry made durable through
// the pinned descriptor on every call (a prior call may have created the
// journal and failed before that fsync). The caller closes the journal.
func (c *Client) ensureCommandJournal(name string) (*os.File, error) {
	root, e := openStateRoot(c.cfg.StateDirectory)
	if e != nil {
		return nil, e
	}
	defer root.Close()
	if e = mkdirJournalAt(root, name, 0o700); e != nil && !errors.Is(e, fs.ErrExist) {
		return nil, e
	}
	dir, e := openPrivateBeneath(root, name, errUnsafeCommandInbox)
	if e != nil {
		return nil, e
	}
	if e = root.Sync(); e != nil {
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
	if e = f.Sync(); e != nil {
		f.Close()
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	if e = renameJournalAt(dir, pending, name); e != nil {
		return e
	}
	return dir.Sync()
}
