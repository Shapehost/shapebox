//go:build linux

package servicecredentials

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCredentialReaderRejectsWritableMountAndSymlink(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root-owned fixture namespace")
	}
	dir, e := os.MkdirTemp("/run", "agents-cloud-credential-test-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "ticket")
	if e = os.WriteFile(path, []byte("fixture"), 0440); e != nil {
		t.Fatal(e)
	}
	if _, e = readFile(path); e == nil || !strings.Contains(e.Error(), "read-only") {
		t.Fatalf("expected writable mount rejection: %v", e)
	}
	link := filepath.Join(dir, "link")
	if e = os.Symlink(path, link); e != nil {
		t.Fatal(e)
	}
	if _, e = readFile(link); e == nil {
		t.Fatal("symlink accepted")
	}
	hard := filepath.Join(dir, "hard")
	if e = os.Link(path, hard); e != nil {
		t.Fatal(e)
	}
	if _, e = readFile(path); e == nil || strings.Contains(e.Error(), "read-only") {
		t.Fatal("hardlinked credential reached mount validation", e)
	}
	if e = os.Remove(hard); e != nil {
		t.Fatal(e)
	}
	if e = os.Chown(path, 65534, 65534); e != nil {
		t.Fatal(e)
	}
	if _, e = readFile(path); e == nil {
		t.Fatal("foreign-owned credential accepted")
	}
}
