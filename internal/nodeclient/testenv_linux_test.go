//go:build linux

package nodeclient

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// nodeclientTestEnvironmentDoc explains the note printed below.
const nodeclientTestEnvironmentDoc = "docs/testing/nodeclient-test-environment.md"

// TestMain notes a test workspace (os.TempDir) that is not memory-backed
// (TST-137). The client's journals fsync every durable write, and the fixtures
// make tens of thousands of them, so the package's run time is the disk's
// fsync latency: on the lab host's disk a full run took 24 minutes (34 with
// -race), near or past go test's default 30-minute timeout, and the test
// running at the deadline got the blame. On tmpfs the same fsyncs cost nothing and the same tests,
// with the same syscalls and assertions, run in a few minutes. The note does
// not change the run; a timeout's output then names its likely cause.
func TestMain(m *testing.M) {
	if note := tempDirNote(os.TempDir()); note != "" {
		fmt.Fprintln(os.Stderr, note)
	}
	os.Exit(m.Run())
}

// tempDirNote is empty when dir is on tmpfs or ramfs, or cannot be checked.
func tempDirNote(dir string) string {
	var fs unix.Statfs_t
	if unix.Statfs(dir, &fs) != nil || fs.Type == unix.TMPFS_MAGIC || fs.Type == unix.RAMFS_MAGIC {
		return ""
	}
	return fmt.Sprintf("nodeclient tests: note: TMPDIR %s is not tmpfs; fsync latency sets this package's run time (24 to 34 min on the lab host's disk: use -timeout 60m, or a tmpfs TMPDIR, where it takes under 10 min); see %s", dir, nodeclientTestEnvironmentDoc)
}

// The note names a disk-backed workspace and stays silent for tmpfs and for a
// path it cannot check.
func TestTempDirNote(t *testing.T) {
	if note := tempDirNote("/proc"); !strings.Contains(note, "/proc is not tmpfs") || !strings.Contains(note, nodeclientTestEnvironmentDoc) {
		t.Fatalf("procfs note %q", note)
	}
	if note := tempDirNote(filepath.Join(t.TempDir(), "missing")); note != "" {
		t.Fatalf("unreadable path note %q", note)
	}
	if _, e := os.Stat("/dev/shm"); e == nil {
		var fs unix.Statfs_t
		if unix.Statfs("/dev/shm", &fs) == nil && fs.Type == unix.TMPFS_MAGIC {
			if note := tempDirNote("/dev/shm"); note != "" {
				t.Fatalf("tmpfs note %q", note)
			}
		}
	}
}
