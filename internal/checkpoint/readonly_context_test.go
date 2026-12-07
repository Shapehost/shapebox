package checkpoint

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// CKP-117: under ReadOnlyContext a store read leaves a dead writer's orphan
// temporary in place and a store mutation refuses before it changes
// anything. Without it the same read sweeps the orphan, so the temporary is
// a real sweep target.
func TestReadOnlyContextNeitherSweepsNorMutates(t *testing.T) {
	s, root, m, src := storeFixture(t)
	ro := ReadOnlyContext(context.Background())
	if _, e := s.Publish(ro, m, src); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatal("publish under a read-only context", e)
	}
	if _, e := os.Lstat(filepath.Join(root, m.CheckpointID)); !os.IsNotExist(e) {
		t.Fatal("a refused publish wrote", e)
	}
	if _, e := s.Publish(context.Background(), m, src); e != nil {
		t.Fatal(e)
	}
	orphan := filepath.Join(root, ".checkpoint-owner-"+strings.Repeat("e", 32))
	if e := os.WriteFile(orphan, []byte("orphan"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, _, e := s.ReadOwnershipMetadata(ro, m.CheckpointID, m.SHA256()); e != nil {
		t.Fatal("read under a read-only context", e)
	}
	if _, e := os.Lstat(orphan); e != nil {
		t.Fatal("a read-only read swept", e)
	}
	if _, e := s.Collect(ro, m.CheckpointID, m.SHA256()); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatal("collect under a read-only context", e)
	}
	if _, e := os.Lstat(orphan); e != nil {
		t.Fatal("a refused mutation swept", e)
	}
	if _, _, e := s.ReadOwnershipMetadata(context.Background(), m.CheckpointID, m.SHA256()); e != nil {
		t.Fatal(e)
	}
	if _, e := os.Lstat(orphan); !os.IsNotExist(e) {
		t.Fatal("the orphan is not a sweep target", e)
	}
}
