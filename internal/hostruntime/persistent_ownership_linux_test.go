//go:build linux

package hostruntime

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestOwnershipProcessStatIdentity(t *testing.T) {
	fields := append([]string{"S"}, strings.Fields(strings.Repeat("0 ", 18))...)
	fields = append(fields, "987654", "0")
	raw := []byte("123 (worker ) tricky\n(name)) " + strings.Join(fields, " "))
	got, e := parseOwnershipProcessStat(raw, 123)
	if e != nil || got != (ProcessIdentity{PID: 123, StartTicks: 987654}) {
		t.Fatalf("identity: %+v %v", got, e)
	}
	changed := []byte(strings.Replace(string(raw), "987654", "987655", 1))
	next, e := parseOwnershipProcessStat(changed, 123)
	if e != nil || next == got {
		t.Fatal("PID reuse not distinguished")
	}
	for _, bad := range [][]byte{raw[:8], []byte(strings.Replace(string(raw), "987654", "0", 1)), []byte(strings.Repeat("x", 4097))} {
		if _, e := parseOwnershipProcessStat(bad, 123); e == nil {
			t.Fatal("accepted malformed identity")
		}
	}
	if _, e := parseOwnershipProcessStat(raw, 124); e == nil {
		t.Fatal("accepted different PID")
	}
}

func TestOwnershipDiskSealsRejectAliasesAndReplacement(t *testing.T) {
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	fd, e := openOwnershipPath(dir, unix.O_RDONLY|unix.O_DIRECTORY)
	if e != nil {
		t.Fatal(e)
	}
	defer unix.Close(fd)
	path := filepath.Join(dir, "root.ext4")
	write := func() {
		t.Helper()
		if e := os.WriteFile(path, []byte("disk"), 0600); e != nil {
			t.Fatal(e)
		}
	}
	write()
	uid, gid := uint32(os.Geteuid()), uint32(os.Getegid())
	original, size, e := ownershipDiskAt(fd, "root.ext4", uid, gid, 4)
	if e != nil || size != 4 {
		t.Fatalf("capture: %v", e)
	}
	if _, _, e := ownershipDiskAt(fd, "root.ext4", uid, gid, 3); e == nil {
		t.Fatal("accepted oversized disk")
	}
	if e := os.Link(path, filepath.Join(dir, "alias")); e != nil {
		t.Fatal(e)
	}
	if _, _, e := ownershipDiskAt(fd, "root.ext4", uid, gid, 4); e == nil {
		t.Fatal("accepted hardlink")
	}
	if e := os.Remove(filepath.Join(dir, "alias")); e != nil {
		t.Fatal(e)
	}
	// Retain the old inode so the replacement cannot coincidentally reuse it.
	old, e := os.Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer old.Close()
	if e := os.Remove(path); e != nil {
		t.Fatal(e)
	}
	write()
	replacement, _, e := ownershipDiskAt(fd, "root.ext4", uid, gid, 4)
	if e != nil || replacement == original {
		t.Fatal("replacement was not distinguished")
	}
	if e := os.Remove(path); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink("alias", path); e != nil {
		t.Fatal(e)
	}
	if _, _, e := ownershipDiskAt(fd, "root.ext4", uid, gid, 4); e == nil {
		t.Fatal("accepted symlink")
	}
	if _, _, e := ownershipDiskAt(fd, "../root.ext4", uid, gid, 4); e == nil {
		t.Fatal("accepted traversal")
	}
	if e := os.Remove(path); e != nil {
		t.Fatal(e)
	}
	if e := unix.Mkfifo(path, 0600); e != nil {
		t.Fatal(e)
	}
	if _, _, e := ownershipDiskAt(fd, "root.ext4", uid, gid, 4); e == nil {
		t.Fatal("accepted FIFO")
	}
}

func TestOwnershipDirectoryRejectsSymlinkAndWidenedMode(t *testing.T) {
	dir := t.TempDir()
	os.Chmod(dir, 0700)
	uid, gid := uint32(os.Geteuid()), uint32(os.Getegid())
	if _, e := ownershipDirectory(dir, uid, gid); e != nil {
		t.Fatal(e)
	}
	alias := filepath.Join(t.TempDir(), "link")
	if e := os.Symlink(dir, alias); e != nil {
		t.Fatal(e)
	}
	if _, e := ownershipDirectory(alias, uid, gid); e == nil {
		t.Fatal("accepted link")
	}
	if e := os.Chmod(dir, 0755); e != nil {
		t.Fatal(e)
	}
	if _, e := ownershipDirectory(dir, uid, gid); e == nil {
		t.Fatal("accepted widened mode")
	}
}

func TestOwnershipCurrentProcessAndPidfd(t *testing.T) {
	got, e := ownershipProcess(os.Getpid())
	if e != nil || got.PID != os.Getpid() || got.StartTicks == 0 {
		t.Fatalf("self identity: %+v %v", got, e)
	}
	fd, e := unix.PidfdOpen(os.Getpid(), 0)
	if e != nil {
		t.Fatal(e)
	}
	defer unix.Close(fd)
	if e := ownershipPIDAlive(fd); e != nil {
		t.Fatal(e)
	}
	if e := ownershipPIDAlive(-1); e == nil {
		t.Fatal("invalid pidfd accepted")
	}
	ns, _, e := ownershipProcObject(fmt.Sprintf("/proc/%d/ns/net", os.Getpid()), unix.O_RDONLY)
	if e != nil || !ns.Valid() {
		t.Fatalf("namespace seal: %v", e)
	}
}
