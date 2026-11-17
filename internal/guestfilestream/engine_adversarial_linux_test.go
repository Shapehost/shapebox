//go:build linux

package guestfilestream

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// M7-03 path attacks against guest file transfer. A non-root guest user (or a
// compromised guest process racing the agent) may plant links or swap
// directories inside the transfer root. The engine must never read or publish
// through a link, never write outside the workspace and never overwrite.

func outsideFile(t *testing.T, root string) (string, []byte) {
	t.Helper()
	outside := filepath.Join(filepath.Dir(root), filepath.Base(root)+"-outside")
	if err := os.Mkdir(outside, 0700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(outside) })
	secret := []byte("host-or-other-user-secret")
	path := filepath.Join(outside, "secret")
	if err := os.WriteFile(path, secret, 0600); err != nil {
		t.Fatal(err)
	}
	return path, secret
}

func assertUnchanged(t *testing.T, path string, want []byte) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("outside file changed: %q %v", got, err)
	}
}

// The workspace directory itself (or the journal) replaced by a symlink to a
// directory outside the root: neither get nor put may follow it.
func TestEngineRefusesSymlinkedWorkspaceAndJournal(t *testing.T) {
	for _, swapped := range []string{"workspace", ".agents-cloud-file-stream"} {
		t.Run(swapped, func(t *testing.T) {
			e, root := engineFixture(t)
			secretPath, secret := outsideFile(t, root)
			if err := os.Symlink(filepath.Dir(secretPath), filepath.Join(root, swapped)); err != nil {
				t.Fatal(err)
			}
			get := engineCommand("1", nil)
			get.Action = ActionGet
			get.ContentSHA256 = ""
			get.MaxBytes = MaxFileBytes
			get.Name = "secret"
			if _, err := e.Prepare(context.Background(), get); err == nil {
				t.Fatal("get followed a symlinked " + swapped)
			}
			data := []byte("planted")
			put := engineCommand("2", data)
			put.Name = "planted"
			if _, err := e.Prepare(context.Background(), put); err == nil {
				t.Fatal("put prepared through a symlinked " + swapped)
			}
			assertUnchanged(t, secretPath, secret)
			entries, _ := os.ReadDir(filepath.Dir(secretPath))
			if len(entries) != 1 {
				t.Fatalf("engine created entries outside the root: %v", entries)
			}
		})
	}
}

// A put whose target name is pre-planted as a dangling symlink, a symlink to an
// existing outside file, a hard link to an outside file, a directory or a FIFO
// must not publish, must not create or modify anything outside the workspace and
// must leave the planted object unchanged.
func TestEnginePutNeverPublishesThroughPlantedTarget(t *testing.T) {
	for _, kind := range []string{"dangling-symlink", "symlink", "hardlink", "directory", "fifo"} {
		t.Run(kind, func(t *testing.T) {
			e, root := engineFixture(t)
			secretPath, secret := outsideFile(t, root)
			workspace := filepath.Join(root, "workspace")
			if err := os.Mkdir(workspace, 0755); err != nil {
				t.Fatal(err)
			}
			data := []byte("guest-upload")
			c := engineCommand("3", data)
			c.Name = "target.bin"
			d := preparedPut(t, e, c, data)
			target := filepath.Join(workspace, c.Name)
			dangling := filepath.Join(filepath.Dir(secretPath), "created-through-link")
			var err error
			switch kind {
			case "dangling-symlink":
				err = os.Symlink(dangling, target)
			case "symlink":
				err = os.Symlink(secretPath, target)
			case "hardlink":
				err = os.Link(secretPath, target)
			case "directory":
				err = os.Mkdir(target, 0755)
			case "fifo":
				err = unix.Mkfifo(target, 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err = e.Commit(context.Background(), c, d); err == nil {
				t.Fatal("commit published over a planted " + kind)
			}
			assertUnchanged(t, secretPath, secret)
			if _, err = os.Lstat(dangling); !os.IsNotExist(err) {
				t.Fatal("commit created a file through a dangling symlink")
			}
			info, err := os.Lstat(target)
			if err != nil {
				t.Fatal("planted target removed", err)
			}
			switch kind {
			case "dangling-symlink", "symlink":
				if info.Mode()&os.ModeSymlink == 0 {
					t.Fatal("planted symlink replaced")
				}
			case "directory":
				if !info.IsDir() {
					t.Fatal("planted directory replaced")
				}
				if entries, _ := os.ReadDir(target); len(entries) != 0 {
					t.Fatal("commit wrote into a planted directory")
				}
			}
		})
	}
}

// A get of a name that is a directory, or a symlink to a directory inside the
// workspace, is refused rather than read.
func TestEngineGetRefusesDirectoriesAndInternalLinks(t *testing.T) {
	for _, kind := range []string{"directory", "symlink-to-sibling"} {
		t.Run(kind, func(t *testing.T) {
			e, root := engineFixture(t)
			workspace := filepath.Join(root, "workspace")
			if err := os.Mkdir(workspace, 0755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(workspace, "sibling"), []byte("x"), 0600); err != nil {
				t.Fatal(err)
			}
			target := filepath.Join(workspace, "name")
			var err error
			if kind == "directory" {
				err = os.Mkdir(target, 0755)
			} else {
				err = os.Symlink("sibling", target)
			}
			if err != nil {
				t.Fatal(err)
			}
			c := engineCommand("4", nil)
			c.Action = ActionGet
			c.ContentSHA256 = ""
			c.MaxBytes = MaxFileBytes
			c.Name = "name"
			if _, err = e.Prepare(context.Background(), c); err == nil {
				t.Fatal("get accepted a " + kind)
			}
		})
	}
}

// Names that are not one direct child never reach the filesystem: the contract
// refuses them before any engine work.
func TestEngineContractRefusesTraversalNames(t *testing.T) {
	e, root := engineFixture(t)
	for _, name := range []string{"..", "../secret", "a/b", "/etc/passwd", ".agents-cloud-file-stream", "workspace/../x"} {
		c := engineCommand("5", []byte("x"))
		c.Name = name
		if c.Validate() == nil {
			t.Fatalf("contract accepted %q", name)
		}
		if _, err := e.Prepare(context.Background(), c); err == nil {
			t.Fatalf("engine accepted %q", name)
		}
	}
	if _, err := os.Stat(filepath.Join(root, ".agents-cloud-file-stream", string(bytes.Repeat([]byte("5"), 32)))); !os.IsNotExist(err) {
		t.Fatal("refused names created transfer state")
	}
}
