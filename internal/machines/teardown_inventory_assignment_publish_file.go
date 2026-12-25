//go:build unix

package machines

import (
	"bytes"
	"context"
	"crypto/sha256"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// Each destination owns one private parent and, after exclusive creation,
// one file. A refusal may leave evidence on disk. Never remove or retry it.
type assignmentDestination struct {
	pairedPrivateFile
	path string
}

func openAssignmentDestination(ctx context.Context, path string) (*assignmentDestination, error) {
	if ctx == nil || assignmentReviewExpired(ctx) || !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return nil, ErrConflict
	}
	parent := filepath.Dir(path)
	fd, err := unix.Open(parent, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, ErrConflict
	}
	d := &assignmentDestination{path: path}
	d.dir = os.NewFile(uintptr(fd), parent)
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode != unix.S_IFDIR|0700 || st.Uid != uint32(os.Geteuid()) {
		d.close()
		return nil, ErrConflict
	}
	d.parent = pairedStamp(st)
	if !d.absent(ctx) {
		d.close()
		return nil, ErrConflict
	}
	return d, nil
}

func (d *assignmentDestination) close() error {
	if d == nil {
		return nil
	}
	var err error
	if d.file != nil {
		err = d.file.Close()
	}
	if d.dir != nil {
		if e := d.dir.Close(); err == nil {
			err = e
		}
	}
	*d = assignmentDestination{}
	return err
}

func (d *assignmentDestination) canonical() bool {
	resolved, err := filepath.EvalSymlinks(d.path)
	return err == nil && resolved == d.path && d.intact()
}

// Check the original parent before each create. A dangling symlink also
// occupies its name. O_EXCL remains mandatory after this preflight.
func (d *assignmentDestination) absent(ctx context.Context) bool {
	if d == nil || d.dir == nil || d.file != nil || ctx == nil || assignmentReviewExpired(ctx) {
		return false
	}
	resolved, err := filepath.EvalSymlinks(d.dir.Name())
	var st unix.Stat_t
	fd := int(d.dir.Fd())
	return err == nil && resolved == d.dir.Name() &&
		unix.Lstat(resolved, &st) == nil && pairedStamp(st) == d.parent &&
		unix.Fstatat(fd, filepath.Base(d.path), &st, unix.AT_SYMLINK_NOFOLLOW) == unix.ENOENT &&
		unix.Fstat(fd, &st) == nil && pairedStamp(st) == d.parent && !assignmentReviewExpired(ctx)
}

func (d *assignmentDestination) write(ctx context.Context, raw []byte) error {
	if d == nil {
		return ErrConflict
	}
	done := false
	defer func() {
		if !done {
			d.close()
		}
	}()
	if len(raw) == 0 || len(raw) > maxAssignmentIssuerSize {
		return ErrConflict
	}
	digest := sha256.Sum256(raw)
	if !d.absent(ctx) {
		return ErrConflict
	}
	const flags = unix.O_RDWR | unix.O_CREAT | unix.O_EXCL | unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_NONBLOCK
	fd, err := unix.Openat(int(d.dir.Fd()), filepath.Base(d.path), flags, 0600)
	if err != nil {
		return ErrConflict
	}
	d.file = os.NewFile(uintptr(fd), d.path)
	// Creating the leaf can change the parent's size and ctime. Retain
	// the original identity, ownership and mode across that transition.
	var parent, leaf unix.Stat_t
	if unix.Fstat(int(d.dir.Fd()), &parent) != nil || uint64(parent.Dev) != d.parent.dev || uint64(parent.Ino) != d.parent.ino ||
		parent.Uid != d.parent.uid || parent.Mode != unix.S_IFDIR|0700 || d.file.Chmod(0600) != nil ||
		unix.Fstat(fd, &leaf) != nil || leaf.Uid != parent.Uid || leaf.Mode != unix.S_IFREG|0600 || leaf.Nlink != 1 || leaf.Size != 0 {
		return ErrConflict
	}
	d.parent, d.record = pairedStamp(parent), pairedStamp(leaf)
	if !d.canonical() || assignmentReviewExpired(ctx) {
		return ErrConflict
	}
	if n, err := d.file.Write(raw); err != nil || n != len(raw) || d.file.Sync() != nil || d.dir.Sync() != nil {
		return ErrConflict
	}
	if unix.Fstat(fd, &leaf) != nil || uint64(leaf.Dev) != d.record.dev || uint64(leaf.Ino) != d.record.ino ||
		leaf.Uid != d.record.uid || leaf.Mode != unix.S_IFREG|0600 || leaf.Nlink != 1 || leaf.Size != int64(len(raw)) {
		return ErrConflict
	}
	d.record = pairedStamp(leaf)
	if !d.matches(ctx, digest) {
		return ErrConflict
	}
	done = true
	return nil
}

func (d *assignmentDestination) matches(ctx context.Context, digest [32]byte) bool {
	if d == nil || ctx == nil || assignmentReviewExpired(ctx) || digest == [32]byte{} || !d.canonical() {
		return false
	}
	h := sha256.New()
	n, err := io.Copy(h, io.NewSectionReader(d.file, 0, d.record.size))
	if err != nil || n != d.record.size || !bytes.Equal(h.Sum(nil), digest[:]) {
		return false
	}
	return d.canonical() && !assignmentReviewExpired(ctx)
}
