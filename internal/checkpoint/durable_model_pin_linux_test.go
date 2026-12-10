//go:build linux

package checkpoint

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// dfPinParent mirrors storeFixture's choice of parent so the recorder is
// exercised on the same filesystem as the durability matrix.
func dfPinParent(t *testing.T) string {
	t.Helper()
	if p := os.Getenv("SHAPEBOX_CHECKPOINT_TEST_PARENT"); p != "" {
		return p
	}
	p, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// TestDFRecorderPinsMaterialisedInodes pins the crash model's identity
// invariant for trees materialised from a recorded state: every materialised
// inode stays pinned while the recorder is live, so a file the step creates
// after unlinking a materialised one can never inherit that node's logical
// identity (and with it, its durable data). Unpinned, ext4/XFS/overlayfs
// recycle the freed number for the next create, which made the M5-05 matrix
// fail on hosts whose test parent is on such a filesystem.
func TestDFRecorderPinsMaterialisedInodes(t *testing.T) {
	parent := dfPinParent(t)
	src, err := os.MkdirTemp(parent, ".checkpoint-df-pin-src-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(src) })
	if err = os.Mkdir(filepath.Join(src, "d"), 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"a", "b", "d/c"} {
		if err = os.WriteFile(filepath.Join(src, name), []byte("payload "+name), 0600); err != nil {
			t.Fatal(err)
		}
	}
	model := newDFModel()
	base := newDFRecorder(t, model, src)
	t.Cleanup(base.close)

	dst, err := os.MkdirTemp(parent, ".checkpoint-df-pin-dst-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dst) })
	inodes, err := model.materialize(base.last, base.rootID, dst)
	if err != nil {
		t.Fatal(err)
	}
	rec := newDFRecorderFrom(t, model, dst, inodes, base.dDirs, base.dData)
	t.Cleanup(rec.close)

	pinned := map[uint64]bool{}
	for _, fd := range rec.pins {
		var st unix.Stat_t
		if err = unix.Fstat(fd, &st); err != nil {
			t.Fatal(err)
		}
		pinned[st.Ino] = true
	}
	for id, ino := range inodes {
		if !pinned[ino] {
			t.Errorf("materialised node %d (inode %d) is not pinned", id, ino)
		}
	}

	// Unlink materialised files, then create new ones: none may alias.
	unlinked := map[dfID]bool{}
	for _, name := range []string{"a", "d/c"} {
		var st unix.Stat_t
		if err = unix.Lstat(filepath.Join(dst, name), &st); err != nil {
			t.Fatal(err)
		}
		unlinked[rec.byIno[st.Ino]] = true
		if err = os.Remove(filepath.Join(dst, name)); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"n1", "n2", "d/n3"} {
		if err = os.WriteFile(filepath.Join(dst, name), []byte("new "+name), 0600); err != nil {
			t.Fatal(err)
		}
	}
	rec.point("after", false)
	img := rec.points[len(rec.points)-1].v
	for _, name := range []string{"n1", "n2", "d/n3"} {
		dir, leaf := img[rec.rootID], name
		if sub, rest, ok := cutDir(name); ok {
			dir, leaf = img[img[rec.rootID].names[sub]], rest
		}
		id := dir.names[leaf]
		if unlinked[id] {
			t.Errorf("new file %s aliases unlinked materialised node %d", name, id)
		}
		if _, durable := rec.dData[id]; durable {
			t.Errorf("new file %s inherited durable data of node %d", name, id)
		}
	}
}

func cutDir(name string) (string, string, bool) {
	dir, leaf := filepath.Split(name)
	if dir == "" {
		return "", name, false
	}
	return filepath.Clean(dir), leaf, true
}
