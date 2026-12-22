//go:build unix

package machines

import (
	"context"
	"os"
	"path/filepath"

	"github.com/shapehost/shapebox/internal/teardownproof"
	"golang.org/x/sys/unix"
)

// The issuer supplies a protected directory path, the observation and a
// separately retained digest. Never take any of these from the requester.
// Keep both descriptors open for the entire challenge.
type pairedPrivateFile struct {
	dir, file      *os.File
	parent, record pairedRecordStamp
}

type pairedRecordFile struct {
	*pairedPrivateFile
	pin      [32]byte
	expected teardownproof.PairedRevalidation
}

type pairedRecordStamp struct {
	dev, ino  uint64
	mode, uid uint32
	links     uint64
	changed   unix.Timespec
	size      int64
}

func pairedStamp(st unix.Stat_t) pairedRecordStamp {
	return pairedRecordStamp{uint64(st.Dev), uint64(st.Ino), uint32(st.Mode), st.Uid, uint64(st.Nlink), st.Ctim, st.Size}
}

func openPairedRecord(ctx context.Context, path string, pin [32]byte, expected teardownproof.PairedRevalidation) (*pairedRecordFile, error) {
	if pin == [32]byte{} {
		return nil, ErrConflict
	}
	file, err := openPairedPrivate(ctx, path, int64(pairedRecordFixed)+1, int64(maxPairedRecordSize))
	if err != nil {
		return nil, ErrConflict
	}
	r := &pairedRecordFile{pairedPrivateFile: file, pin: pin, expected: expected}
	if _, _, err := r.read(ctx); err != nil {
		r.close()
		return nil, ErrConflict
	}
	return r, nil
}

func openPairedPrivate(ctx context.Context, path string, minSize, maxSize int64) (*pairedPrivateFile, error) {
	if ctx == nil || ctx.Err() != nil || !filepath.IsAbs(path) || filepath.Clean(path) != path || minSize < 1 || maxSize < minSize || maxSize > int64(maxPairedRecordSize) {
		return nil, ErrConflict
	}
	const flags = unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_NOCTTY
	parent := filepath.Dir(path)
	d, err := unix.Open(parent, flags|unix.O_DIRECTORY, 0)
	if err != nil {
		return nil, ErrConflict
	}
	r := &pairedPrivateFile{dir: os.NewFile(uintptr(d), parent)}
	var dir, record unix.Stat_t
	if unix.Fstat(d, &dir) != nil || dir.Mode != unix.S_IFDIR|0700 || dir.Uid != uint32(os.Geteuid()) ||
		unix.Fstatat(d, filepath.Base(path), &record, unix.AT_SYMLINK_NOFOLLOW) != nil ||
		record.Mode != unix.S_IFREG|0600 || record.Uid != dir.Uid || record.Nlink != 1 ||
		record.Size < minSize || record.Size > maxSize {
		r.close()
		return nil, ErrConflict
	}
	fd, err := unix.Openat(d, filepath.Base(path), flags, 0)
	if err != nil {
		r.close()
		return nil, ErrConflict
	}
	r.file = os.NewFile(uintptr(fd), path)
	r.parent, r.record = pairedStamp(dir), pairedStamp(record)
	if !r.intact() {
		r.close()
		return nil, ErrConflict
	}
	return r, nil
}

func (r *pairedPrivateFile) close() {
	if r.file != nil {
		r.file.Close()
	}
	if r.dir != nil {
		r.dir.Close()
	}
}

func (r *pairedPrivateFile) intact() bool {
	if r == nil || r.file == nil || r.dir == nil {
		return false
	}
	var st unix.Stat_t
	return unix.Fstat(int(r.dir.Fd()), &st) == nil && pairedStamp(st) == r.parent &&
		unix.Lstat(r.dir.Name(), &st) == nil && pairedStamp(st) == r.parent &&
		unix.Fstat(int(r.file.Fd()), &st) == nil && pairedStamp(st) == r.record &&
		unix.Fstatat(int(r.dir.Fd()), filepath.Base(r.file.Name()), &st, unix.AT_SYMLINK_NOFOLLOW) == nil && pairedStamp(st) == r.record
}

func (r *pairedRecordFile) read(ctx context.Context) (teardownSignedReview, [2][]byte, error) {
	var zero teardownSignedReview
	var none [2][]byte
	if r == nil || ctx == nil || ctx.Err() != nil || !r.intact() {
		return zero, none, ErrConflict
	}
	raw := make([]byte, r.record.size)
	defer clear(raw)
	if n, err := r.file.ReadAt(raw, 0); err != nil || n != len(raw) {
		return zero, none, ErrConflict
	}
	inventory, approvals, err := decodePairedRecord(raw, r.pin, r.expected)
	if err != nil || !r.intact() || ctx.Err() != nil {
		return zero, none, ErrConflict
	}
	return inventory, approvals, nil
}

// Revalidate the same private record around each potentially blocking
// retrieval of the signed plan commitment. The issuer still checks both
// approvals and current history independently of these file observations.
func (r *pairedRecordFile) checkedCommitment(ctx context.Context, expected teardownproof.PairedRevalidation, custody pairedPlanCustody) ([32]byte, error) {
	if r == nil || r.expected != expected || custody == nil {
		return [32]byte{}, ErrConflict
	}
	if _, _, err := r.read(ctx); err != nil {
		return [32]byte{}, ErrConflict
	}
	pin, err := custody(ctx)
	if err != nil {
		return [32]byte{}, ErrConflict
	}
	if _, _, err := r.read(ctx); err != nil {
		return [32]byte{}, ErrConflict
	}
	return pin, nil
}
