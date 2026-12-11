//go:build linux

package installer

import (
	"context"
	"errors"
	"os"
	"strings"
	"syscall"
	"testing"
)

// privateTestRoot returns a directory that passes safePath: t.TempDir()
// when TMPDIR is private (labci's /root/tmp), else a temporary directory
// under a private HOME (hosted CI runs with TMPDIR=/tmp, mode 1777, and
// HOME=/root), removed at cleanup. It skips only when neither is private.
// PR #1038 adds privateParent with the same purpose to this package; one of
// the two can be removed once both have merged.
func privateTestRoot(t *testing.T) string {
	t.Helper()
	if dir := t.TempDir(); func() bool { _, e := safePath(dir, true); return e == nil }() {
		return dir
	}
	home, err := os.UserHomeDir()
	if err == nil {
		_, err = safePath(home, true)
	}
	if err != nil {
		t.Skip("neither TMPDIR nor HOME is free of group- or other-writable ancestors:", err)
	}
	dir, err := os.MkdirTemp(home, ".installer-identity-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	if _, err = safePath(dir, true); err != nil {
		t.Fatal(err)
	}
	return dir
}

// Preflight blocks when it cannot read the boot ID or the XFS UUID, and
// records them when it can. The readers are substituted; the data directory
// must pass safePath (privateTestRoot).
func TestObserveBlocksWithoutBootOrFilesystemUUID(t *testing.T) {
	dir := privateTestRoot(t)
	c := Config{DataDir: dir, MinMemoryBytes: 1, MinDiskBytes: 1, Artifacts: []Artifact{{Kind: "node-agent", Path: "/nonexistent/node-agent", SHA256: strings.Repeat("a", 64)}}}
	goodBoot := func() ([]byte, error) { return []byte(idBootA + "\n"), nil }
	var seen struct{ device, inode uint64 }
	goodUUID := func(path string, device, inode uint64) (string, error) {
		if path != dir {
			return "", errors.New("wrong path")
		}
		seen.device, seen.inode = device, inode
		return idUUIDA, nil
	}
	defer func(b func() ([]byte, error), u func(string, uint64, uint64) (string, error)) {
		readBootID, readFilesystemUUID = b, u
	}(readBootID, readFilesystemUUID)
	for name, c2 := range map[string]struct {
		boot     func() ([]byte, error)
		uuid     func(string, uint64, uint64) (string, error)
		blocked  string
		wantBoot string
		wantUUID string
	}{
		"both readable":     {goodBoot, goodUUID, "", idBootA, idUUIDA},
		"boot unreadable":   {func() ([]byte, error) { return nil, errors.New("no boot_id") }, goodUUID, "identity.boot", "", idUUIDA},
		"boot malformed":    {func() ([]byte, error) { return []byte("not-a-boot-id\n"), nil }, goodUUID, "identity.boot", "", idUUIDA},
		"uuid unreadable":   {goodBoot, func(string, uint64, uint64) (string, error) { return "", syscall.ENOTTY }, "storage.uuid", idBootA, ""},
		"uuid with garbage": {goodBoot, func(string, uint64, uint64) (string, error) { return idUUIDB, errors.New("partial") }, "storage.uuid", idBootA, ""},
	} {
		t.Run(name, func(t *testing.T) {
			readBootID, readFilesystemUUID = c2.boot, c2.uuid
			s, err := Observe(context.Background(), c)
			if err != nil {
				t.Fatal(err)
			}
			if s.BootID != c2.wantBoot || s.FilesystemUUID != c2.wantUUID {
				t.Fatalf("boot %q uuid %q, want %q %q", s.BootID, s.FilesystemUUID, c2.wantBoot, c2.wantUUID)
			}
			status := map[string]string{}
			for _, f := range s.Findings {
				status[f.Code] = f.Status
			}
			if c2.blocked != "" && (status[c2.blocked] != "Blocked" || s.Status != "Blocked") {
				t.Fatalf("finding %s = %q, snapshot %s; want Blocked", c2.blocked, status[c2.blocked], s.Status)
			}
			for _, code := range []string{"identity.boot", "storage.uuid"} {
				if code != c2.blocked && status[code] != "" {
					t.Fatalf("unexpected finding %s = %s", code, status[code])
				}
			}
			if c2.wantUUID != "" && (seen.device != s.DataDevice || seen.inode != s.DataInode || s.DataInode == 0) {
				t.Fatalf("UUID read for %d/%d, snapshot %d/%d", seen.device, seen.inode, s.DataDevice, s.DataInode)
			}
		})
	}
}

// filesystemUUID reads the UUID only for the directory observed: another
// device or inode at the path is refused before any ioctl.
func TestFilesystemUUIDRequiresObservedDirectory(t *testing.T) {
	dir := t.TempDir()
	var st syscall.Stat_t
	if err := syscall.Stat(dir, &st); err != nil {
		t.Fatal(err)
	}
	for name, id := range map[string][2]uint64{
		"other inode":  {uint64(st.Dev), st.Ino + 1},
		"other device": {uint64(st.Dev) + 1, st.Ino},
	} {
		if _, err := filesystemUUID(dir, id[0], id[1]); err == nil || err.Error() != "data directory changed during observation" {
			t.Errorf("%s: got %v, want the changed-during-observation refusal", name, err)
		}
	}
	// The observed directory reaches the ioctl: on a filesystem other than
	// XFS that is ENOTTY, never the identity refusal.
	if _, err := filesystemUUID(dir, uint64(st.Dev), st.Ino); err != nil && err.Error() == "data directory changed during observation" {
		t.Fatal("the observed directory was refused as changed")
	}
}
