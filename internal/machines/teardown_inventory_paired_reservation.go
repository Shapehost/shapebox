//go:build unix

package machines

import (
	"context"
	"os"
	"path/filepath"

	"github.com/shapehost/shapebox/internal/teardownproof"
	"golang.org/x/sys/unix"
)

// Provision once outside the supervisor. Retain the original directory pin
// separately for the entire export window, including across process exit.
// Never recreate a missing directory, re-pin on restart or recover a
// partially written reservation. A new review requires a fresh export.
type pairedReservationAuthority struct {
	Path    string
	Device  uint64
	Inode   uint64
	Changed unix.Timespec
	Export  string
}

func pinPairedReservation(path string, e teardownproof.PairedRevalidation) (pairedReservationAuthority, error) {
	var st unix.Stat_t
	if _, err := e.Message([32]byte{1}); err != nil || !filepath.IsAbs(path) || filepath.Clean(path) != path ||
		unix.Lstat(path, &st) != nil || st.Mode != unix.S_IFDIR|0700 || st.Uid != uint32(os.Geteuid()) {
		return pairedReservationAuthority{}, ErrConflict
	}
	return pairedReservationAuthority{path, uint64(st.Dev), uint64(st.Ino), st.Ctim, e.ExportSHA256}, nil
}

// Consume the entire export before accepting the first challenge. Neither
// request bytes, phase, client identity nor response key select the slot.
// The retained marker is never unlinked, even after an uncertain flush.
func (a pairedReservationAuthority) reserve(ctx context.Context, e teardownproof.PairedRevalidation, client teardownproof.QualifiedClient, key [32]byte) (*pairedServiceSession, *pairedPrivateFile, error) {
	s, err := newPairedServiceSession(ctx, e, client, key)
	if err != nil {
		return nil, nil, ErrConflict
	}
	pin, err := pinPairedReservation(a.Path, e)
	if err != nil || pin != a {
		return nil, nil, ErrConflict
	}
	fd, err := unix.Open(a.Path, unix.O_DIRECTORY|unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, ErrConflict
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || uint64(st.Dev) != a.Device || uint64(st.Ino) != a.Inode ||
		st.Ctim != a.Changed || st.Mode != unix.S_IFDIR|0700 || st.Uid != uint32(os.Geteuid()) || !s.live() {
		return nil, nil, ErrConflict
	}
	name := "spent-" + a.Export
	out, err := unix.Openat(fd, name, unix.O_CREAT|unix.O_EXCL|unix.O_WRONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, nil, ErrConflict
	}
	f := os.NewFile(uintptr(out), name)
	n, writeErr := f.WriteString(a.Export)
	var marker unix.Stat_t
	ok := writeErr == nil && n == len(a.Export) && f.Sync() == nil && unix.Fstat(out, &marker) == nil
	closeErr := f.Close()
	if unix.Fsync(fd) != nil || !ok || closeErr != nil || !s.live() {
		return nil, nil, ErrConflict
	}
	held, err := openPairedPrivate(ctx, filepath.Join(a.Path, name), int64(n), int64(n))
	if err != nil {
		return nil, nil, ErrConflict
	}
	if held.parent.dev != a.Device || held.parent.ino != a.Inode || held.record != pairedStamp(marker) ||
		!held.intact() || !s.live() {
		held.close()
		return nil, nil, ErrConflict
	}
	s.reservation = held
	return s, held, nil
}
