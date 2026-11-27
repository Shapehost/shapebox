//go:build linux

package createkill

import (
	"os"
	"path/filepath"
	"testing"
)

// TestRootFSRefusesLinksAndReadsBelowRoot runs the record reader on a real
// synthetic tree: a link anywhere on the path is hostile, never followed.
func TestRootFSRefusesLinksAndReadsBelowRoot(t *testing.T) {
	root := t.TempDir()
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	must(os.MkdirAll(filepath.Join(root, "ws/fleet"), 0o700))
	must(os.WriteFile(filepath.Join(root, "ws/fleet/ok.json"), []byte(`{"a":1}`), 0o600))
	must(os.WriteFile(filepath.Join(root, "ws/fleet/empty.json"), nil, 0o600))
	must(os.WriteFile(filepath.Join(root, "outside.json"), []byte(`{"b":2}`), 0o600))
	must(os.Symlink(filepath.Join(root, "outside.json"), filepath.Join(root, "ws/fleet/link.json")))
	must(os.Symlink(filepath.Join(root, "ws/fleet"), filepath.Join(root, "ws/alias")))
	must(os.Symlink("../../../etc/passwd", filepath.Join(root, "ws/fleet/up.json")))
	fs := RootFS{Root: root}
	for p, want := range map[string]State{
		"/ws/fleet/ok.json":    Complete,
		"/ws/fleet/empty.json": Empty,
		"/ws/fleet/none.json":  Absent,
		"/ws/fleet/link.json":  Hostile,
		"/ws/alias/ok.json":    Hostile,
		"/ws/fleet/up.json":    Hostile,
		"/ws/fleet":            Hostile,
	} {
		if got := ReadRecord(fs, p).State; got != want {
			t.Errorf("%s: %s, want %s", p, got, want)
		}
	}
	if _, e := fs.ReadFile("/ws/../outside.json", 64); e == nil {
		t.Error("read a non-clean path")
	}
	if _, e := fs.ReadFile("/ws/fleet/ok.json", 3); e == nil {
		t.Error("read past the bound")
	}
	names, e := fs.List("/ws/fleet")
	if e != nil || len(names) != 4 {
		t.Fatalf("%v %v", names, e)
	}
	if _, e := fs.List("/ws/alias"); e == nil {
		t.Error("listed through a link")
	}
	if e := fs.WriteControl("/ws/fleet/link.json", "1"); e == nil {
		t.Error("wrote through a link")
	}
	must(os.MkdirAll(filepath.Join(root, "sys/fs/cgroup/x"), 0o700))
	must(os.WriteFile(filepath.Join(root, "sys/fs/cgroup/x/cgroup.freeze"), []byte("0\n"), 0o600))
	must(os.WriteFile(filepath.Join(root, "sys/fs/cgroup/x/cgroup.procs"), []byte("1\n"), 0o600))
	for _, w := range [][2]string{{"/ws/fleet/ok.json", "1"}, {"/sys/fs/cgroup/x/cgroup.procs", "1"}, {"/sys/fs/cgroup/x/cgroup.freeze", "2"}} {
		if e := fs.WriteControl(w[0], w[1]); e == nil {
			t.Errorf("wrote %s=%s", w[0], w[1])
		}
	}
	if e := fs.WriteControl("/sys/fs/cgroup/x/cgroup.freeze", "1"); e != nil {
		t.Errorf("freeze write: %v", e)
	}
	if b, _ := os.ReadFile(filepath.Join(root, "ws/fleet/ok.json")); string(b) != `{"a":1}` {
		t.Error("record changed")
	}
	if b, _ := os.ReadFile(filepath.Join(root, "outside.json")); string(b) != `{"b":2}` {
		t.Error("outside file changed")
	}
}
