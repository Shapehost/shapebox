//go:build linux

package hostruntime

import (
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"testing"
)

func TestResourceEnvelopeBoundedDescriptorRead(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "value"), []byte("12345"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("value", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if _, err = resourceReadAt(fd, "value", 4); err == nil {
		t.Fatal("oversized read accepted")
	}
	if _, err = resourceReadAt(fd, "link", 64); err == nil {
		t.Fatal("symlink accepted")
	}
	b, err := resourceReadAt(fd, "value", 5)
	if err != nil || string(b) != "12345" {
		t.Fatalf("exact read: %q %v", b, err)
	}
	if err = os.Rename(dir, dir+"-moved"); err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir + "-moved")
	if err = os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "value"), []byte("other"), 0600); err != nil {
		t.Fatal(err)
	}
	b, err = resourceReadAt(fd, "value", 5)
	if err != nil || string(b) != "12345" {
		t.Fatal("read followed replacement path", string(b), err)
	}
}
func TestResourceEnvelopeMemTotal(t *testing.T) {
	if n, e := resourceMemTotal([]byte("MemTotal: 1024 kB\nMemAvailable: 1 kB\n")); e != nil || n != 1<<20 {
		t.Fatal(n, e)
	}
	for _, raw := range []string{"", "MemTotal: 0 kB", "MemTotal: -1 kB", "MemTotal: 1 MB", "MemTotal: 9007199254740992 kB", "MemTotal: 1 kB\nMemTotal: 1 kB"} {
		if _, e := resourceMemTotal([]byte(raw)); e == nil {
			t.Fatal("invalid total accepted", raw)
		}
	}
}
func TestResourceEnvelopeRootControlsMissingOnly(t *testing.T) {
	dir := t.TempDir()
	fd, e := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if e != nil {
		t.Fatal(e)
	}
	defer unix.Close(fd)
	values, e := resourceMemoryControls(fd, true)
	if e != nil || len(values) != 2 || values[0] != "max" || values[1] != "max" {
		t.Fatal(values, e)
	}
	if _, e = resourceMemoryControls(fd, false); e == nil {
		t.Fatal("missing nonroot controls accepted")
	}
	if e = os.WriteFile(filepath.Join(dir, "memory.max"), []byte("max"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = resourceMemoryControls(fd, true); e == nil {
		t.Fatal("root controller file accepted")
	}
	if e = os.WriteFile(filepath.Join(dir, "memory.swap.max"), []byte("0"), 0600); e != nil {
		t.Fatal(e)
	}
	values, e = resourceMemoryControls(fd, false)
	if e != nil || values[0] != "max" || values[1] != "0" {
		t.Fatal(values, e)
	}
}
