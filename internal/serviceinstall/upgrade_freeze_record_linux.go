package serviceinstall

import (
	"bytes"
	"context"
	"io"
	"os"
	"runtime"

	"golang.org/x/sys/unix"
)

const (
	freezeIntentName      = "freeze-intent.json"
	freezeIntentByteLimit = 8192
)

// A pin exists only after a successful write, both syncs and readback.
// Retain the original inode until ownership checks and cleanup finish.
type freezeIntentFile struct {
	file     *os.File
	stamp    upgradeJournalStamp
	expected []byte
}

// The caller protects and durably provisions a separate, empty directory
// for this attempt outside DATA. The expected bytes come from a validated
// intent. A file alone never establishes ownership of a freeze.
func writeFreezeIntent(ctx context.Context, dir *os.File, raw []byte) (*freezeIntentFile, error) {
	if upgradeReviewExpired(ctx) || dir == nil || len(raw) == 0 || len(raw) > freezeIntentByteLimit {
		return nil, ErrRecoveryRequired
	}
	defer runtime.KeepAlive(dir)
	want := bytes.Clone(raw)
	if _, err := freezeDirectoryStamp(dir, false); err != nil || upgradeReviewExpired(ctx) {
		return nil, ErrRecoveryRequired
	}
	fd, err := unix.Openat2(int(dir.Fd()), freezeIntentName, &unix.OpenHow{
		Flags:   unix.O_WRONLY | unix.O_CREAT | unix.O_EXCL | unix.O_CLOEXEC | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_NOCTTY,
		Mode:    0600,
		Resolve: drainResolve | unix.RESOLVE_NO_XDEV,
	})
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	// Never unlink or retry a partial write. Keep the created inode pinned
	// until the durable name and contents have been read back independently.
	f := os.NewFile(uintptr(fd), freezeIntentName)
	var st unix.Stat_t
	n, err := f.Write(want)
	if err != nil || n != len(want) || unix.Fstat(fd, &st) != nil || f.Sync() != nil || dir.Sync() != nil {
		f.Close()
		return nil, ErrRecoveryRequired
	}
	got, err := readFreezeIntent(ctx, dir, want)
	if err != nil || got != interruptedStamp(st) || !bytes.Equal(raw, want) || upgradeReviewExpired(ctx) {
		f.Close()
		return nil, ErrRecoveryRequired
	}
	return &freezeIntentFile{f, got, want}, nil
}

func (pin *freezeIntentFile) verify(ctx context.Context, dir *os.File) error {
	if pin == nil || pin.file == nil || dir == nil || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	defer runtime.KeepAlive(pin.file)
	got, err := readFreezeIntent(ctx, dir, pin.expected)
	var held unix.Stat_t
	if err != nil || got != pin.stamp || unix.Fstat(int(pin.file.Fd()), &held) != nil || interruptedStamp(held) != pin.stamp || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	return nil
}

// Always enumerate from offset zero, independently of prior checks.
func freezeDirectoryStamp(dir *os.File, present bool) (upgradeJournalStamp, error) {
	defer runtime.KeepAlive(dir)
	var zero upgradeJournalStamp
	var held, named unix.Stat_t
	fd := int(dir.Fd())
	if unix.Fstat(fd, &held) != nil || held.Mode != unix.S_IFDIR|0700 || held.Uid != 0 || held.Gid != 0 {
		return zero, ErrRecoveryRequired
	}
	fresh, err := interruptedOpen(fd, ".", unix.O_DIRECTORY)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	view := os.NewFile(uintptr(fresh), ".")
	names, err := journalNames(view, 1)
	if view.Close() != nil || err != nil || (present && (len(names) != 1 || names[0] != freezeIntentName)) || (!present && len(names) != 0) ||
		rootPath(dir.Name(), true) != nil || unix.Lstat(dir.Name(), &named) != nil ||
		interruptedStamp(named) != interruptedStamp(held) {
		return zero, ErrRecoveryRequired
	}
	return interruptedStamp(held), nil
}

func readFreezeIntent(ctx context.Context, dir *os.File, want []byte) (upgradeJournalStamp, error) {
	var zero upgradeJournalStamp
	before, err := freezeDirectoryStamp(dir, true)
	if err != nil || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	// The journal reader checks type, owner, mode, link count and size
	// and opens the exact listed inode without following links or mounts.
	s := upgradeJournalSnapshot{stamps: make(map[string]upgradeJournalStamp), remaining: int64(len(want))}
	f, err := s.open(dir, freezeIntentName, false)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	stamp := s.stamps[f.Name()]
	got, err := io.ReadAll(io.LimitReader(f, int64(len(want)+1)))
	after, scanErr := freezeDirectoryStamp(dir, true)
	var held, named unix.Stat_t
	if err != nil || !bytes.Equal(got, want) || scanErr != nil || before != after ||
		unix.Fstat(int(f.Fd()), &held) != nil || held.Mode != unix.S_IFREG|0600 || held.Uid != 0 || held.Gid != 0 || held.Nlink != 1 ||
		unix.Fstatat(int(dir.Fd()), freezeIntentName, &named, unix.AT_SYMLINK_NOFOLLOW) != nil ||
		interruptedStamp(held) != stamp || interruptedStamp(named) != stamp {
		f.Close()
		return zero, ErrRecoveryRequired
	}
	if f.Close() != nil || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	return stamp, nil
}
