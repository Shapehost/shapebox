package serviceinstall

import (
	"crypto/sha256"
	"fmt"
	stdhash "hash"
	"io"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"golang.org/x/sys/unix"
)

// Only for an exclusively held, quiescent test fixture with trusted ancestors.
// Compare logical contents, not inode numbers or timestamps across starts.
// Within a read, reject replacements and metadata changes.
func snapshotHelperWorkspace(path string) ([32]byte, error) {
	var zero [32]byte
	parent, err := os.Open(filepath.Dir(path))
	if err != nil {
		return zero, err
	}
	defer parent.Close()
	s := helperSnapshot{hash: sha256.New(), entries: 16384, bytes: 128 << 20}
	if err := s.visit(parent, filepath.Base(path), ".", 0); err != nil {
		return zero, err
	}
	return [32]byte(s.hash.Sum(nil)), nil
}

type helperSnapshot struct {
	hash    stdhash.Hash
	entries int
	bytes   int64
}

func (s *helperSnapshot) visit(parent *os.File, name, rel string, depth int) error {
	if depth > 64 || s.entries <= 0 {
		return ErrRecoveryRequired
	}
	s.entries--
	var listed unix.Stat_t
	if err := unix.Fstatat(int(parent.Fd()), name, &listed, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	dir := listed.Mode&unix.S_IFMT == unix.S_IFDIR
	flags := unix.O_RDONLY | unix.O_NONBLOCK
	if dir {
		flags |= unix.O_DIRECTORY
	} else if depth == 0 || listed.Mode&unix.S_IFMT != unix.S_IFREG || listed.Nlink != 1 || listed.Size < 0 || listed.Size > s.bytes {
		return ErrRecoveryRequired
	}
	f, err := openDrainAt(parent, name, flags)
	if err != nil {
		return err
	}
	defer f.Close()
	stable := func(st unix.Stat_t) bool {
		return st.Dev == listed.Dev && st.Ino == listed.Ino && st.Mode == listed.Mode && st.Uid == listed.Uid && st.Gid == listed.Gid && st.Size == listed.Size && st.Mtim == listed.Mtim && st.Ctim == listed.Ctim
	}
	var st unix.Stat_t
	if unix.Fstat(int(f.Fd()), &st) != nil || !stable(st) {
		return ErrRecoveryRequired
	}
	fmt.Fprintf(s.hash, "%q %o %d %d\n", rel, st.Mode, st.Uid, st.Gid)
	if dir {
		names, err := f.Readdirnames(s.entries + 1)
		if err != nil && err != io.EOF {
			return err
		}
		if len(names) > s.entries {
			return ErrRecoveryRequired
		}
		slices.Sort(names)
		for _, child := range names {
			if err := s.visit(f, child, filepath.Join(rel, child), depth+1); err != nil {
				return err
			}
		}
	} else {
		s.bytes -= st.Size
		fmt.Fprintf(s.hash, "%d\n", st.Size)
		n, err := io.Copy(s.hash, io.LimitReader(f, st.Size+1))
		if err != nil {
			return err
		}
		if n != st.Size {
			return ErrRecoveryRequired
		}
	}
	if unix.Fstat(int(f.Fd()), &st) != nil || !stable(st) || unix.Fstatat(int(parent.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW) != nil || !stable(st) {
		return ErrRecoveryRequired
	}
	return nil
}

func TestHelperWorkspaceObservations(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "journal")
	digest := func() [32]byte {
		t.Helper()
		got, err := snapshotHelperWorkspace(root)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	last := digest()
	change := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		got := digest()
		if got == last || got != digest() {
			t.Fatal("missing or unstable change")
		}
		last = got
	}
	change(os.Chmod(root, 0750))
	change(os.Mkdir(filepath.Join(root, "empty"), 0700))
	change(os.WriteFile(file, []byte("ab"), 0600))
	change(os.WriteFile(file, []byte("ba"), 0600))
	change(os.Chmod(file, 0400))
	if os.Geteuid() == 0 {
		change(os.Chown(file, 61001, -1))
		change(os.Chown(file, -1, 61001))
	}
	change(os.Rename(file, file+"\n"))
	refuse := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		if got, err := snapshotHelperWorkspace(root); err == nil || got != [32]byte{} {
			t.Fatal("accepted unsupported entry")
		}
		if err := os.Remove(file); err != nil {
			t.Fatal(err)
		}
	}
	refuse(os.Link(file+"\n", file))
	refuse(os.Symlink("empty", file))
	refuse(unix.Mkfifo(file, 0600))
	// Exercise both bounds without allocating a large fixture.
	for _, budget := range []helperSnapshot{
		{hash: sha256.New(), entries: 2, bytes: 100},
		{hash: sha256.New(), entries: 10, bytes: 1},
	} {
		parent, err := os.Open(filepath.Dir(root))
		if err != nil {
			t.Fatal(err)
		}
		err = budget.visit(parent, filepath.Base(root), ".", 0)
		parent.Close()
		if err != ErrRecoveryRequired {
			t.Fatal("snapshot exceeded budget", err)
		}
	}
}
