//go:build linux

package androidruntime

import (
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"testing"
)

func TestStorageBlockIdentityRejectsRegularAndSymlink(t *testing.T) {
	dir := t.TempDir()
	regular := filepath.Join(dir, "regular")
	link := filepath.Join(dir, "alias")
	if e := os.WriteFile(regular, []byte("not a device"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink(regular, link); e != nil {
		t.Fatal(e)
	}
	for _, p := range []string{regular, link} {
		if _, e := blockDeviceIdentity(p, 0); e == nil {
			t.Fatal("accepted", p)
		}
	}
}
func TestStorageBlockIdentityLinuxRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root and CAP_MKNOD")
	}
	dir := t.TempDir()
	block := filepath.Join(dir, "vda")
	character := filepath.Join(dir, "character")
	alias := filepath.Join(dir, "alias")
	dev := unix.Mkdev(254, 0)
	if e := unix.Mknod(block, unix.S_IFBLK|0600, int(dev)); e != nil {
		t.Fatal(e)
	}
	if e := unix.Mknod(character, unix.S_IFCHR|0600, int(dev)); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink(block, alias); e != nil {
		t.Fatal(e)
	}
	if id, e := blockDeviceIdentity(block, dev); e != nil || id != "254:0" {
		t.Fatal(id, e)
	}
	if _, e := blockDeviceIdentity(block, unix.Mkdev(254, 16)); e == nil {
		t.Fatal("accepted wrong mounted device")
	}
	for _, p := range []string{character, alias} {
		if _, e := blockDeviceIdentity(p, dev); e == nil {
			t.Fatal("accepted", p)
		}
	}
	if e := os.Chown(block, 123, 0); e != nil {
		t.Fatal(e)
	}
	if _, e := blockDeviceIdentity(block, dev); e == nil {
		t.Fatal("accepted foreign device owner")
	}
}
