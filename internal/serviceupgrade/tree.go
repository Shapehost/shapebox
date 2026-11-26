package serviceupgrade

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"syscall"

	"github.com/ccycv/agents-cloud/internal/release"
)

// ErrHelperStartWritesStateUndeclared: starting the target helper on a drained
// workspace changed it, but the release declares helper_start_writes_state false
// (design §3.2). Such a release would keep automatic rollback it must not have.
var ErrHelperStartWritesStateUndeclared = errors.New("helper_start_writes_state_undeclared: the helper changed a drained workspace but the release declares false")

// MaxTreeEntries bounds a tree digest; a drained fixture workspace is far smaller.
const MaxTreeEntries = 1 << 16

// TreeDigest hashes a directory tree by path, type, permission and special mode bits,
// owner, group and content: a regular file's bytes, a symbolic link's target. It never
// follows a link. Times are not part of it. It is the before/after comparison of the
// helper_start_writes_state release test (design §3.2); the test that starts a
// helper on a drained workspace runs in U3's disposable systemd container.
func TreeDigest(root string) (string, error) {
	st, e := os.Lstat(root)
	if e != nil || !st.IsDir() {
		return "", errors.New("tree root must be a directory")
	}
	var lines []string
	e = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if len(lines) >= MaxTreeEntries {
			return errors.New("tree exceeds entry bound")
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		sys, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return errors.New("owner unavailable")
		}
		mode := info.Mode()
		content := ""
		switch {
		case mode.IsRegular():
			content, err = fileDigest(path)
		case mode&fs.ModeSymlink != 0:
			content, err = os.Readlink(path)
		}
		if err != nil {
			return err
		}
		// %q keeps every field unambiguous whatever bytes a name or target holds.
		lines = append(lines, fmt.Sprintf("%q %s %o %d %d %q\n", rel, mode.Type().String(), uint32(mode.Perm())|uint32(sys.Mode)&0o7000, sys.Uid, sys.Gid, content))
		return nil
	})
	if e != nil {
		return "", e
	}
	sort.Strings(lines)
	h := sha256.New()
	for _, l := range lines {
		io.WriteString(h, l)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
func fileDigest(path string) (string, error) {
	f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return "", e
	}
	defer f.Close()
	h := sha256.New()
	if _, e = io.Copy(h, f); e != nil {
		return "", e
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// CheckHelperStartDeclaration compares a drained workspace's tree digest before and
// after the target helper started on it. Declaring true is always allowed (it only
// gives up automatic rollback); declaring false while the tree changed is refused.
func CheckHelperStartDeclaration(c release.Compat, before, after string) error {
	if len(before) != 64 || len(after) != 64 {
		return errors.New("tree digests required")
	}
	if !c.HelperStartWritesState && before != after {
		return ErrHelperStartWritesStateUndeclared
	}
	return nil
}
