//go:build linux

package hostruntime

import (
	"context"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"testing"
)

func TestClaimedRetirementPinnedTreeRenameAndReplacement(t *testing.T) {
	root := t.TempDir()
	if e := os.Mkdir(filepath.Join(root, "stage"), 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(root, "stage", "memory.bin"), []byte("preserved partial copy"), 0600); e != nil {
		t.Fatal(e)
	}
	fd, e := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if e != nil {
		t.Fatal(e)
	}
	defer unix.Close(fd)
	tree, e := retirementTree(context.Background(), fd, "stage", uint32(os.Geteuid()))
	if e != nil {
		t.Fatal(e)
	}
	defer tree.Close()
	if e = tree.Revalidate(); e != nil {
		t.Fatal(e)
	}
	if e = unix.Renameat2(fd, "stage", fd, "quarantine", unix.RENAME_NOREPLACE); e != nil {
		t.Fatal(e)
	}
	if e = tree.revalidate(true); e != nil {
		t.Fatal("rename invalidated child pins", e)
	}
	file := filepath.Join(root, "quarantine", "memory.bin")
	if e = os.Rename(file, file+".original"); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(file, []byte("preserved partial copy"), 0600); e != nil {
		t.Fatal(e)
	}
	if e = tree.revalidate(true); e == nil {
		t.Fatal("substituted file accepted")
	}
}
func TestClaimedRetirementTreeRejectsSymlinkAndHardlink(t *testing.T) {
	for _, kind := range []string{"symlink", "hardlink"} {
		t.Run(kind, func(t *testing.T) {
			root := t.TempDir()
			if e := os.Mkdir(filepath.Join(root, "stage"), 0700); e != nil {
				t.Fatal(e)
			}
			target := filepath.Join(root, "target")
			if e := os.WriteFile(target, []byte("foreign"), 0600); e != nil {
				t.Fatal(e)
			}
			link := filepath.Join(root, "stage", "alias")
			var e error
			if kind == "symlink" {
				e = os.Symlink(target, link)
			} else {
				e = os.Link(target, link)
			}
			if e != nil {
				t.Fatal(e)
			}
			fd, e := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
			if e != nil {
				t.Fatal(e)
			}
			defer unix.Close(fd)
			if tree, e := retirementTree(context.Background(), fd, "stage", uint32(os.Geteuid())); e == nil {
				tree.Close()
				t.Fatal("alias accepted")
			}
		})
	}
}
