//go:build linux

package nodeclient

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
	if _, e = readCredentialFile(path); e == nil || !strings.Contains(e.Error(), "read-only") {
		t.Fatalf("expected writable mount rejection: %v", e)
	}
	link := filepath.Join(dir, "link")
	if e = os.Symlink(path, link); e != nil {
		t.Fatal(e)
	}
	if _, e = readCredentialFile(link); e == nil {
		t.Fatal("symlink accepted")
	}
	if e = os.Chown(path, 65534, 65534); e != nil {
		t.Fatal(e)
	}
	if _, e = readCredentialFile(path); e == nil {
		t.Fatal("foreign-owned credential accepted")
	}
}
