//go:build linux

package hostruntime

import (
	"context"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"testing"
)

func transitionPredecessorTreeFixture(t *testing.T, p Profile, id string) ([]resumeRetirementObject, int64) {
	t.Helper()
	parent := filepath.Join(p.Workspace, "checkpoint-resume-quarantine")
	root := filepath.Join(parent, id)
	if err := os.MkdirAll(root, 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"root.ext4", "data.ext4", "checkpoint-memory.bin"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte("retained predecessor "+name), 0600); err != nil {
			t.Fatal(err)
		}
	}
	fd, err := unix.Open(parent, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	tree, err := retirementTree(context.Background(), fd, id, p.UID)
	if err != nil {
		t.Fatal(err)
	}
	defer tree.Close()
	return tree.Inventory(), tree.bytes
}
