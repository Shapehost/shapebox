//go:build linux

package hostruntime

import (
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"testing"
)

func TestPersistentDiskFlushRejectsSymlinkFIFOAndOversize(t *testing.T) {
	dir := t.TempDir()
	regular := filepath.Join(dir, "disk")
	if e := os.WriteFile(regular, []byte("disk"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := syncPersistentDisk(regular, false); e != nil {
		t.Fatal(e)
	}
	link := filepath.Join(dir, "link")
	if e := os.Symlink(regular, link); e != nil {
		t.Fatal(e)
	}
	if e := syncPersistentDisk(link, false); e == nil {
		t.Fatal("followed retained disk symlink")
	}
	fifo := filepath.Join(dir, "fifo")
	if e := unix.Mkfifo(fifo, 0600); e != nil {
		t.Fatal(e)
	}
	if e := syncPersistentDisk(fifo, false); e == nil {
		t.Fatal("accepted FIFO")
	}
	f, e := os.Create(filepath.Join(dir, "large"))
	if e != nil {
		t.Fatal(e)
	}
	if e = f.Truncate((256 << 20) + 1); e != nil {
		f.Close()
		t.Fatal(e)
	}
	if e = f.Close(); e != nil {
		t.Fatal(e)
	}
	if e = syncPersistentDisk(filepath.Join(dir, "large"), false); e == nil {
		t.Fatal("accepted oversized disk")
	}
	missing := filepath.Join(dir, "missing")
	if e = syncPersistentDisk(missing, true); e != nil {
		t.Fatal("partial startup missing image", e)
	}
	if e = syncPersistentDisk(missing, false); e == nil {
		t.Fatal("missing running disk accepted")
	}
}
func TestPersistentStopBeforeJailCreationStillVerifiesSources(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "source")
	if e := os.WriteFile(source, []byte("image"), 0600); e != nil {
		t.Fatal(e)
	}
	digest := generationDigest([]byte("image"))
	profile := Profile{RootFS: Artifact{Path: source, SHA256: digest}, DataDisk: Artifact{Path: source, SHA256: digest}}
	session := &persistentSession{p: profile, work: dir, cg: filepath.Join(dir, "missing-cgroup"), ns: filepath.Join(dir, "missing-netns"), pidfd: -1, jailfd: -1}
	if e := session.Stop(); e != nil {
		t.Fatal("pre-jail cleanup failed", e)
	}
	if e := os.WriteFile(source, []byte("changed"), 0600); e != nil {
		t.Fatal(e)
	}
	session = &persistentSession{p: profile, work: dir, cg: filepath.Join(dir, "missing-cgroup"), ns: filepath.Join(dir, "missing-netns"), pidfd: -1, jailfd: -1}
	if e := session.Stop(); e == nil || session.stopped {
		t.Fatal("changed source allowed terminal cleanup")
	}
}
