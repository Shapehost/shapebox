package serviceinstall

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRollbackRootMatches(t *testing.T) {
	for _, name := range []string{
		"private", "system", "nil", "closed", "wrong name", "unclean", "relative",
		"file", "missing", "replacement", "symlink", "ancestor symlink", "ancestor replacement",
		"owner", "group", "writable", "ancestor owner", "ancestor writable",
	} {
		t.Run(name, func(t *testing.T) {
			base := rootFixture(t)
			parent := filepath.Join(base, "parent")
			path := filepath.Join(parent, "installed")
			journalOK(t, os.Mkdir(parent, 0755))
			if name == "file" {
				journalOK(t, os.WriteFile(path, nil, 0600))
			} else {
				journalOK(t, os.Mkdir(path, 0700))
			}
			expected := path
			if name == "unclean" {
				path = parent + "/./installed"
				expected = path
			}
			if name == "relative" {
				t.Chdir(parent)
				path, expected = "installed", "installed"
			}
			dir, err := os.Open(path)
			journalOK(t, err)
			defer dir.Close()
			other := filepath.Join(base, "other")
			switch name {
			case "system":
				journalOK(t, os.Chmod(path, 0755))
			case "nil":
				dir = nil
			case "closed":
				journalOK(t, dir.Close())
			case "wrong name":
				// The expected path still names the very same inode.
				journalOK(t, os.Rename(path, other))
				expected = other
			case "missing":
				journalOK(t, os.Rename(path, other))
			case "replacement":
				journalOK(t, os.Rename(path, other))
				journalOK(t, os.Mkdir(path, 0700))
			case "symlink":
				journalOK(t, os.Rename(path, other))
				journalOK(t, os.Symlink(other, path))
			case "ancestor symlink":
				journalOK(t, os.Rename(parent, other))
				journalOK(t, os.Symlink(other, parent))
			case "ancestor replacement":
				journalOK(t, os.Rename(parent, other))
				journalOK(t, os.MkdirAll(path, 0700))
			case "owner":
				journalOK(t, os.Chown(path, 101, 0))
			case "group":
				journalOK(t, os.Chown(path, 0, 101))
			case "writable":
				journalOK(t, os.Chmod(path, 0775))
			case "ancestor owner":
				journalOK(t, os.Chown(parent, 101, 0))
			case "ancestor writable":
				journalOK(t, os.Chmod(parent, 0757))
			}
			if got, want := rollbackRootMatches(dir, expected), name == "private" || name == "system"; got != want {
				t.Fatalf("directory match = %t, want %t", got, want)
			}
		})
	}
}
