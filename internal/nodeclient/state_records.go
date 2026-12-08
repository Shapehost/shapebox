package nodeclient

// SEC-90 slice 3: the node agent's state-root records act below the pinned
// state directory.
//
// The records that live directly in the state directory (the identity and
// its lock, the revocation marker, the security floor and the pending
// upgrade record it reads, the certificate recovery receipt and its
// archives, the exec retention watermark and the exec retirement journal)
// were created, read, renamed, linked, removed and fsynced by path. An
// exchange of the state directory with a symlink (renameat2
// RENAME_EXCHANGE) between two of those calls would make the agent read,
// or publish its record in, a copy outside the tree. Each operation now
// pins the state directory once (openStateRoot: no final symlink, a
// directory of the agent's user) and does every step relative to that
// descriptor: the reads and creates with openat2 (RESOLVE_BENEATH |
// RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS, O_NOFOLLOW), the renames,
// links and unlinks with the *at calls, and the barriers through
// syncJournal. There is no fallback to a path: without openat2 the
// operation refuses.
//
// Crash consistency is unchanged: each writer creates the same temporary
// name, writes and fsyncs it, renames it over the record and fsyncs the
// state directory, in the same order.

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// stateRootOpenedHook is test-only: when set, pinStateRoot calls it with
// every state directory descriptor it returns, and the trust-stage tool
// (pinTrustStageDir) with each directory it pins, so a test can move the
// pinned directory away inside a product call (SEC-90 slices 3 and 4). It
// is nil in production and never configured from the environment.
var stateRootOpenedHook func(*os.File)

// pinStateRoot is openStateRoot for the state-root records. The caller
// closes the descriptor.
func pinStateRoot(state string) (*os.File, error) {
	root, e := openStateRoot(state)
	if e != nil {
		return nil, e
	}
	if stateRootOpenedHook != nil {
		stateRootOpenedHook(root)
	}
	return root, nil
}

// errStateTempExhausted mirrors os.CreateTemp's give-up after 10000 names.
var errStateTempExhausted = errors.New("no unused temporary name")

// createStateTempAt is os.CreateTemp(state, pattern) below the pinned state
// directory: a fresh name (the last "*" of pattern, or its end, replaced by
// a random number) created O_EXCL with mode 0600, never through a symlink.
func createStateTempAt(root *os.File, pattern string) (string, *os.File, error) {
	prefix, suffix := pattern, ""
	if i := strings.LastIndex(pattern, "*"); i >= 0 {
		prefix, suffix = pattern[:i], pattern[i+1:]
	}
	for range 10000 {
		var b [4]byte
		if _, e := rand.Read(b[:]); e != nil {
			return "", nil, e
		}
		name := prefix + strconv.FormatUint(uint64(binary.LittleEndian.Uint32(b[:])), 10) + suffix
		f, e := openJournalAt(root, name, syscall.O_RDWR|syscall.O_CREAT|syscall.O_EXCL, 0o600)
		if errors.Is(e, fs.ErrExist) {
			continue
		}
		if e != nil {
			return "", nil, e
		}
		return name, f, nil
	}
	return "", nil, &os.PathError{Op: "createtemp", Path: filepath.Join(root.Name(), pattern), Err: errStateTempExhausted}
}

// replaceStateRecordAt replaces the state-root record name with raw, as
// every CreateTemp writer did by path: a temporary file from pattern, made
// mode 0600, written and fsynced, closed, then (when set) beforeRename,
// renamed over name, and the state directory fsynced. The temporary name
// is removed on every return.
func replaceStateRecordAt(root *os.File, pattern, name string, raw []byte, beforeRename func() error) error {
	temporary, f, e := createStateTempAt(root, pattern)
	if e != nil {
		return e
	}
	defer unlinkJournalAt(root, temporary)
	if e = f.Chmod(0o600); e == nil {
		_, e = f.Write(raw)
	}
	if e == nil {
		e = syncJournal(f)
	}
	if closeErr := f.Close(); e == nil {
		e = closeErr
	}
	if e == nil && beforeRename != nil {
		e = beforeRename()
	}
	if e != nil {
		return e
	}
	if e = renameJournalAt(root, temporary, name); e != nil {
		return e
	}
	return syncJournal(root)
}

// replaceStatePendingAt replaces the exec record name with raw through the
// fixed temporary name+".pending", as the exec retention and retirement
// writers did by path: a stale temporary file is read (refused unless it
// is a private exec record) and removed, the temporary file is created
// O_EXCL, optionally made mode 0600, written and fsynced, renamed over
// name, and the state directory fsynced.
func replaceStatePendingAt(root *os.File, name string, raw []byte, chmod bool) error {
	temporary := name + ".pending"
	if _, e := readExecFileAt(root, temporary); e == nil {
		if e = unlinkJournalAt(root, temporary); e != nil {
			return e
		}
	} else if !os.IsNotExist(e) {
		return e
	}
	f, e := openJournalAt(root, temporary, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL, 0o600)
	if e != nil {
		return e
	}
	defer unlinkJournalAt(root, temporary)
	if chmod {
		e = f.Chmod(0o600)
	}
	if e == nil {
		_, e = f.Write(raw)
	}
	if e == nil {
		e = syncJournal(f)
	}
	closeErr := f.Close()
	if e != nil {
		return e
	}
	if closeErr != nil {
		return closeErr
	}
	if e = renameJournalAt(root, temporary, name); e != nil {
		return e
	}
	return syncJournal(root)
}

// Errors of readStateSecretAt, config.ReadSecret's refusals.
var (
	errStateSecretNotPrivate = errors.New("secret must be a private regular file")
	errStateSecretOwner      = errors.New("secret must be owned by effective user")
	errStateSecretChanged    = errors.New("secret changed during open")
	errStateSecretSize       = errors.New("secret size outside bounds")
)

// readStateSecretAt is config.ReadSecret for the state-root record name
// below the pinned state directory: checked without following, opened once
// without following and without blocking, refused unless the descriptor is
// the inode the check saw, still a private regular file of the agent's
// user, and 1 to 16384 bytes. A missing record is returned as is
// (os.IsNotExist).
func readStateSecretAt(root *os.File, name string) ([]byte, error) {
	before, e := lstatJournalAt(root, name)
	if e != nil {
		return nil, e
	}
	if before.Mode&syscall.S_IFMT != syscall.S_IFREG || before.Mode&0o077 != 0 {
		return nil, errStateSecretNotPrivate
	}
	if before.Uid != uint32(os.Geteuid()) {
		return nil, errStateSecretOwner
	}
	f, e := openJournalAt(root, name, syscall.O_RDONLY|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	after, e := journalStat(f)
	if e != nil {
		return nil, e
	}
	if after.Mode&syscall.S_IFMT != syscall.S_IFREG || after.Uid != uint32(os.Geteuid()) || after.Dev != before.Dev || after.Ino != before.Ino || after.Mode&0o077 != 0 {
		return nil, errStateSecretChanged
	}
	data, e := io.ReadAll(io.LimitReader(f, 16385))
	if e != nil {
		return nil, e
	}
	if len(data) == 0 || len(data) > 16384 {
		return nil, errStateSecretSize
	}
	return data, nil
}

// readStateSecret pins the state directory and reads one state-root record
// below it (readStateSecretAt).
func readStateSecret(state, name string) ([]byte, error) {
	root, e := pinStateRoot(state)
	if e != nil {
		return nil, e
	}
	defer root.Close()
	return readStateSecretAt(root, name)
}
