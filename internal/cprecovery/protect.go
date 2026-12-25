// Package cprecovery implements the operator backup and restore path for a
// whole control-plane installation: a consistent PostgreSQL metadata backup,
// a manifest of referenced object-store artifacts, a separately wrapped export
// of identity/signing keys and a fenced restore into a separate installation.
//
// Nothing in this package prints or logs secret values. Every output is created
// exclusively with private permissions under a parent that is neither group nor
// world writable and is not inside a Git work tree.
package cprecovery

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// ErrRefused is wrapped by every refusal so callers can print a stable,
// non-secret reason without database or file contents.
var ErrRefused = errors.New("control-plane recovery refused")

func refuse(stage, reason string) error {
	return fmt.Errorf("%w: %s: %s", ErrRefused, stage, reason)
}

// refuseErr is refuse for a typed cause that callers may match with errors.As.
func refuseErr(stage string, cause error) error {
	return fmt.Errorf("%w: %s: %w", ErrRefused, stage, cause)
}

// maxDocumentBytes bounds inventory.json and the sealed manifest member.
// artifacts.json has its own derived bound, maxArtifactsDocumentBytes.
const maxDocumentBytes = 64 << 20

// guardOutputParent refuses output locations that would expose or version
// sensitive material: relative paths, symlinked or group/world-writable
// directories, foreign owners and any ancestor that is a Git work tree.
func guardOutputParent(path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return errors.New("output path must be clean and absolute")
	}
	parent := filepath.Dir(path)
	for dir := parent; ; dir = filepath.Dir(dir) {
		st, err := os.Lstat(dir)
		if err != nil {
			return errors.New("output ancestry unavailable")
		}
		if st.Mode()&os.ModeSymlink != 0 && dir == parent {
			return errors.New("output parent must not be a symlink")
		}
		if dir == parent {
			if !st.IsDir() || st.Mode().Perm()&0o022 != 0 {
				return errors.New("output parent must be a directory without group/world write access")
			}
			if sys, ok := st.Sys().(*syscall.Stat_t); !ok || (sys.Uid != uint32(os.Geteuid()) && sys.Uid != 0) {
				return errors.New("output parent must be owned by the operator or root")
			}
		}
		if _, err := os.Lstat(filepath.Join(dir, ".git")); err == nil {
			return errors.New("output must not be inside a Git work tree")
		}
		if dir == filepath.Dir(dir) {
			break
		}
	}
	// A symlinked ancestor can place the parent inside a Git work tree that
	// the lexical walk above never visits; check the resolved ancestry too.
	real, err := filepath.EvalSymlinks(parent)
	if err != nil {
		return errors.New("output ancestry unavailable")
	}
	for dir := real; ; dir = filepath.Dir(dir) {
		if _, err := os.Lstat(filepath.Join(dir, ".git")); err == nil {
			return errors.New("output must not be inside a Git work tree")
		}
		if dir == filepath.Dir(dir) {
			return nil
		}
	}
}

// CreatePrivateFile applies the same protected, exclusive output rule to other
// operator commands that create new secret material (for example the execution
// signing key): a clean absolute path, a parent that is not a symlink, not
// group/world writable and owned by the operator or root, no Git work tree in
// the lexical or resolved ancestry, O_EXCL|O_NOFOLLOW 0600 creation and fsync of
// the file and its directory. It never replaces an existing path.
func CreatePrivateFile(path string, data []byte) error { return createPrivateFile(path, data) }

// createPrivateFile exclusively creates a 0600 file, writes data, fsyncs the
// file and its directory. It never replaces an existing path.
func createPrivateFile(path string, data []byte) error { return createFile(path, data, 0o600) }

// createFile is createPrivateFile with an explicit mode, for public outputs
// (a custody identity is 0644) that keep every other output rule.
func createFile(path string, data []byte, mode os.FileMode) error {
	if err := guardOutputParent(path); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, mode)
	if err != nil {
		return errors.New("output already exists or cannot be created")
	}
	if err = f.Chmod(mode); err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return errors.New("private output write failed")
	}
	return syncDir(filepath.Dir(path))
}

func privateJSON(v any) ([]byte, error) {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

func createPrivateJSON(path string, v any) error {
	raw, err := privateJSON(v)
	if err != nil {
		return err
	}
	return createPrivateFile(path, raw)
}

func syncDir(path string) error {
	d, err := os.Open(path)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// createPrivateDir exclusively creates a 0700 directory for one attempt.
func createPrivateDir(path string) error {
	if err := guardOutputParent(path); err != nil {
		return err
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		return errors.New("output directory already exists or cannot be created")
	}
	if err := os.Chmod(path, 0o700); err != nil {
		return err
	}
	return syncDir(filepath.Dir(path))
}

// openProtected opens a regular, single-link, operator-owned file without
// group/world access, rejecting symlinks and replacement between lstat/open.
func openProtected(path string) (*os.File, os.FileInfo, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, nil, errors.New("protected input path must be clean and absolute")
	}
	parent, err := os.Lstat(filepath.Dir(path))
	if err != nil || !parent.IsDir() || parent.Mode().Perm()&0o022 != 0 {
		return nil, nil, errors.New("protected input parent is unsafe")
	}
	before, err := os.Lstat(path)
	if err != nil {
		return nil, nil, errors.New("protected input unavailable")
	}
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, errors.New("protected input unavailable")
	}
	f := os.NewFile(uintptr(fd), path)
	after, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, nil, errors.New("protected input unavailable")
	}
	sys, ok := after.Sys().(*syscall.Stat_t)
	if !ok || !after.Mode().IsRegular() || !os.SameFile(before, after) || after.Mode().Perm()&0o077 != 0 || sys.Uid != uint32(os.Geteuid()) || sys.Nlink != 1 {
		f.Close()
		return nil, nil, errors.New("protected input must be a private single-link regular file owned by the operator")
	}
	return f, after, nil
}

func readProtected(path string, limit int64) ([]byte, error) {
	f, st, err := openProtected(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if st.Size() > limit {
		return nil, &DocumentTooLargeError{Name: filepath.Base(path), Bytes: st.Size(), Limit: limit}
	}
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(raw)) != st.Size() {
		return nil, errors.New("protected input changed while reading")
	}
	return raw, nil
}

// hashProtected streams a protected file and returns its SHA-256 and size.
func hashProtected(path string) (string, int64, error) {
	return hashProtectedContext(context.Background(), path)
}

type protectedReader struct {
	ctx  context.Context
	file *os.File
}

func (r protectedReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.file.Read(p)
}

func hashProtectedContext(ctx context.Context, path string) (string, int64, error) {
	f, st, err := openProtected(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, protectedReader{ctx, f})
	if err != nil || n != st.Size() {
		return "", 0, errors.New("protected input changed while hashing")
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// guardProtectedDir requires an operator-owned directory without group/world access.
func guardProtectedDir(path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return errors.New("directory must be clean and absolute")
	}
	st, err := os.Lstat(path)
	if err != nil || !st.IsDir() || st.Mode().Perm()&0o077 != 0 {
		return errors.New("backup directory must be a private directory")
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); !ok || sys.Uid != uint32(os.Geteuid()) {
		return errors.New("backup directory must be owned by the operator")
	}
	return nil
}

func sha256Hex(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func freeBytes(path string) (uint64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, err
	}
	return uint64(st.Bavail) * uint64(st.Bsize), nil
}

// chmodPrivate tightens a file created by a child tool and syncs it.
func chmodPrivate(path string) error {
	if err := os.Chmod(path, 0o600); err != nil {
		return errors.New("cannot protect tool output")
	}
	f, err := os.Open(path)
	if err != nil {
		return errors.New("cannot open tool output")
	}
	defer f.Close()
	return f.Sync()
}
