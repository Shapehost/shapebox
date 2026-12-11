//go:build linux

package installer

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// INS-42: the node units omit RestrictSUIDSGID= (systemd's filter for it
// fails every openat2), so the inventory agent, which runs as root, can leave
// a set-user-ID-root file below DATA/node-agent. DATA root 0700 keeps other
// accounts from reaching it by path, so preflight and both apply checks
// enforce it instead of advising it. It does not stop the agent from passing
// an open descriptor; NoExecPaths=/ in the unit covers that.

func boundaryDir(t *testing.T, mode os.FileMode) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "data")
	if e := os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.Chmod(dir, mode); e != nil {
		t.Fatal(e)
	}
	return dir
}

func TestDataBoundaryRequiresExactly0700(t *testing.T) {
	uid := uint32(os.Geteuid())
	for _, tc := range []struct {
		mode os.FileMode
		ok   bool
	}{
		{0700, true}, {0755, false}, {0750, false}, {0711, false}, {0701, false}, {0710, false}, {0770, false}, {0500, false},
	} {
		info, e := os.Lstat(boundaryDir(t, tc.mode))
		if e != nil {
			t.Fatal(e)
		}
		if got := dataBoundary(info, uid) == nil; got != tc.ok {
			t.Errorf("mode %#o: accepted=%v, want %v", tc.mode, got, tc.ok)
		}
	}
	// Another owner, a symlink to a 0700 directory and a 0700 file are refused.
	dir := boundaryDir(t, 0700)
	info, _ := os.Lstat(dir)
	if dataBoundary(info, uid+1) == nil {
		t.Error("directory of another owner accepted")
	}
	link := dir + "-link"
	if e := os.Symlink(dir, link); e != nil {
		t.Fatal(e)
	}
	if info, _ = os.Lstat(link); dataBoundary(info, uid) == nil {
		t.Error("symlink accepted")
	}
	file := filepath.Join(dir, "file")
	if e := os.WriteFile(file, nil, 0700); e != nil {
		t.Fatal(e)
	}
	if info, _ = os.Lstat(file); dataBoundary(info, uid) == nil {
		t.Error("regular file accepted")
	}
}

// requireDataBoundary is the apply-time check (Apply and, under the lock,
// applyWithRoots): it demands root ownership.
func TestRequireDataBoundaryAtApply(t *testing.T) {
	for _, mode := range []os.FileMode{0755, 0750, 0711} {
		if e := requireDataBoundary(boundaryDir(t, mode)); e == nil {
			t.Errorf("apply accepted DATA mode %#o", mode)
		}
	}
	if e := requireDataBoundary(filepath.Join(t.TempDir(), "missing")); e == nil {
		t.Error("missing DATA accepted")
	}
	e := requireDataBoundary(boundaryDir(t, 0700))
	if os.Geteuid() == 0 && e != nil {
		t.Errorf("apply refused a root 0700 DATA: %v", e)
	}
	if os.Geteuid() != 0 && e == nil {
		t.Error("apply accepted a DATA not owned by root")
	}
}

// Preflight reports the boundary as its own Blocked finding.
func TestPreflightBlocksDataWithout0700(t *testing.T) {
	parent := privateParent(t)
	c := Config{Artifacts: []Artifact{{Kind: "node-agent", Path: "/nonexistent/node-agent", SHA256: strings.Repeat("a", 64)}}, MinMemoryBytes: 1, MinDiskBytes: 1}
	for _, tc := range []struct {
		mode    os.FileMode
		blocked bool
	}{{0755, true}, {0750, true}, {0711, true}, {0700, os.Geteuid() != 0}} {
		c.DataDir = filepath.Join(parent, fmt.Sprintf("data-%o", tc.mode))
		if e := os.Mkdir(c.DataDir, 0700); e != nil {
			t.Fatal(e)
		}
		if e := os.Chmod(c.DataDir, tc.mode); e != nil {
			t.Fatal(e)
		}
		s, e := Observe(context.Background(), c)
		if e != nil {
			t.Fatal(e)
		}
		found := false
		for _, f := range s.Findings {
			if f.Code == "storage.data_boundary" {
				found = f.Status == "Blocked"
			}
			if f.Code == "storage.path" {
				t.Fatalf("mode %#o: preflight refused the path itself: %s", tc.mode, f.Detail)
			}
		}
		if found != tc.blocked {
			t.Errorf("mode %#o: storage.data_boundary Blocked=%v, want %v", tc.mode, found, tc.blocked)
		}
		if tc.blocked && s.Status == "PreflightPassed" {
			t.Errorf("mode %#o: preflight passed", tc.mode)
		}
	}
}

// privateParent returns a directory with no group- or other-writable
// ancestor, so preflight reaches the boundary check: t.TempDir() when TMPDIR
// is private, else a temporary directory under HOME (root's 0700 /root in the
// CI container), removed at cleanup.
func privateParent(t *testing.T) string {
	t.Helper()
	if dir := t.TempDir(); func() bool { _, e := safePath(dir, true); return e == nil }() {
		return dir
	}
	home, e := os.UserHomeDir()
	if e == nil {
		_, e = safePath(home, true)
	}
	if e != nil {
		t.Skipf("neither TMPDIR nor HOME is free of writable ancestors, so preflight stops at storage.path before the boundary check")
	}
	dir, e := os.MkdirTemp(home, ".installer-boundary-test-")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}
