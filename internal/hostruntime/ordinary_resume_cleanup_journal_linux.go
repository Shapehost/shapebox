//go:build linux

package hostruntime

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

const ordinaryCleanupJournalMaxBytes = 1 << 20
const ordinaryCleanupJournalDirectory = OrdinaryResumeCleanupFamily

func ordinaryCleanupDirectory(root int, create bool) (int, error) {
	if create {
		if err := durableNamespace("mkdir", "ensure:"+ordinaryCleanupJournalDirectory, func() error { return unix.Mkdirat(root, ordinaryCleanupJournalDirectory, 0700) }); err != nil && err != unix.EEXIST {
			return -1, err
		}
	}
	fd, err := ordinaryDisposalDirectory(root, ordinaryCleanupJournalDirectory)
	if err != nil {
		return -1, err
	}
	if create {
		if err = durableSyncDir(root, "ensure:"+ordinaryCleanupJournalDirectory); err != nil {
			unix.Close(fd)
			return -1, err
		}
	}
	return fd, nil
}
func ordinaryCleanupRead(root int, name string, out any) error {
	if filepath.Base(name) != name {
		return ErrInvalid
	}
	dir, err := ordinaryCleanupDirectory(root, false)
	if err != nil {
		return err
	}
	defer unix.Close(dir)
	fd, err := unix.Openat(dir, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&07777 != 0600 || st.Uid != 0 || st.Nlink != 1 || st.Size < 1 || st.Size > ordinaryCleanupJournalMaxBytes {
		return ErrRecoveryRequired
	}
	raw, err := io.ReadAll(io.LimitReader(f, ordinaryCleanupJournalMaxBytes+1))
	if err != nil {
		return err
	}
	if len(raw) > ordinaryCleanupJournalMaxBytes || decode(raw, out) != nil {
		return ErrRecoveryRequired
	}
	// Lookups report success and executors unlink payload on the strength of
	// these records. Each was published by a fsynced no-replace rename, but a
	// writer whose directory fsync failed (or that died before it) leaves a
	// name a power cut may remove: make the entry durable first.
	if err = durableSyncFile(f, "read:"+name); err != nil {
		return err
	}
	return durableSyncDir(dir, "read:"+name)
}

// Writes are immutable no-replace publications. Only unpublished staging is
// reusable after a crash; a prior published record must match byte-for-byte.
func ordinaryCleanupWrite(root int, name string, value any) error {
	if filepath.Base(name) != name {
		return ErrInvalid
	}
	raw, err := json.Marshal(value)
	if err != nil || len(raw) > ordinaryCleanupJournalMaxBytes {
		return ErrInvalid
	}
	dir, err := ordinaryCleanupDirectory(root, true)
	if err != nil {
		return err
	}
	defer unix.Close(dir)
	var existing json.RawMessage
	err = ordinaryCleanupRead(root, name, &existing)
	if err == nil {
		if !bytes.Equal(existing, raw) {
			return ErrRecoveryRequired
		}
		return durableSyncDir(dir, "replay:"+name)
	}
	if !os.IsNotExist(err) {
		return err
	}
	temp := ".publish-" + name + ".tmp"
	fd := -1
	err = durableNamespace("create", "staging:"+name, func() error {
		var e error
		fd, e = unix.Openat(dir, temp, unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0600)
		return e
	})
	if err != nil {
		if fd >= 0 {
			unix.Close(fd)
		}
		return err
	}
	f := os.NewFile(uintptr(fd), temp)
	defer f.Close()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&07777 != 0600 || st.Uid != 0 || st.Nlink != 1 {
		return ErrRecoveryRequired
	}
	if err = durableTruncate(f, 0, "staging:"+name); err != nil {
		return err
	}
	if _, err = durableWriteAt(f, raw, 0, "staging:"+name); err != nil {
		return err
	}
	if err = durableSyncFile(f, "staging:"+name); err != nil {
		return err
	}
	if err = durableSyncDir(dir, "staging-dir:"+name); err != nil {
		return err
	}
	if err = durableNamespace("rename", "publish:"+name, func() error { return unix.Renameat2(dir, temp, dir, name, unix.RENAME_NOREPLACE) }); err != nil {
		return err
	}
	return durableSyncDir(dir, "publish:"+name)
}
