//go:build linux

package m3teardown

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestM5ConsoleTailIsArchivedAndRemoved (runbook N1, REV_S5 step 9): plan
// lists /var/lib/agents-cloud-helper as a required, exact entry with the
// tail's whole inventory; apply renames it into the /var/lib anchor as
// helper-console, byte for byte (the refused launch's empty tail included),
// and nothing of it is left under /var/lib.
func TestM5ConsoleTailIsArchivedAndRemoved(t *testing.T) {
	mf := newM5Fixture(t)
	src := HelperConsole + "/" + consoleOwner + "/" + consoleSource + ".log.1"
	before, err := os.ReadFile(mf.env.path(src))
	if err != nil {
		t.Fatal(err)
	}
	sha, m, err := mf.planM5()
	if err != nil {
		t.Fatal(err)
	}
	var en *ManifestEntry
	for i := range m.Entries {
		if m.Entries[i].Source == HelperConsoleRoot {
			en = &m.Entries[i]
		}
	}
	if en == nil || !en.Present || en.Optional || en.Mutation != exact || en.Origin != OriginHelper || en.Target != Anchors[2]+"/"+consoleTailArchive {
		t.Fatalf("plan's console tail entry %+v", en)
	}
	rel := func(p string) string { return strings.TrimPrefix(p, HelperConsoleRoot+"/") }
	for _, p := range []string{".", "console", rel(src), "console/" + consoleOwner + "/" + consoleRefused + ".log", "console/base/" + consoleSource + ".log"} {
		if _, ok := en.Inventory[p]; !ok {
			t.Fatalf("plan's console tail inventory lacks %s: %v", p, en.Inventory)
		}
	}
	if r := en.Inventory[rel(src)]; r.SHA256 != digest(before) || r.Size != int64(len(before)) {
		t.Fatalf("plan did not hash the tail: %+v", r)
	}
	if _, ok := m.Listings["/var/lib"][filepath.Base(HelperConsoleRoot)]; !ok {
		t.Fatal("plan's /var/lib listing does not record the tail's parent")
	}
	r, err := mf.apply(sha)
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := exists(mf.env.path(HelperConsoleRoot)); ok {
		t.Fatal("the console tail is left under /var/lib")
	}
	now, err := mf.env.listing("/var/lib")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := now[filepath.Base(HelperConsoleRoot)]; ok {
		t.Fatal("/var/lib still lists the console tail")
	}
	dst := en.Target + "/" + rel(src)
	got, err := os.ReadFile(mf.env.path(dst))
	if err != nil || !bytes.Equal(got, before) {
		t.Fatalf("archive %s differs: %v", dst, err)
	}
	inv, err := mf.env.inventory(en.Target, mf.env.entryPolicy(en.EntrySpec), false)
	if err != nil {
		t.Fatal(err)
	}
	for k, want := range en.Inventory {
		g := inv[k]
		if g.Kind != want.Kind || g.Mode != want.Mode || g.SHA256 != want.SHA256 || g.Size != want.Size || g.Inode != want.Inode || g.UID != 0 || g.GID != NodeGID || want.GID != NodeGID {
			t.Fatalf("archived %s: %+v, planned %+v", k, g, want)
		}
	}
	if len(inv) != len(en.Inventory) {
		t.Fatalf("archive holds %d paths, the plan %d", len(inv), len(en.Inventory))
	}
	found := false
	for _, a := range r.Archived {
		if a.Source == HelperConsoleRoot && a.Target == en.Target && a.Present {
			found = true
		}
	}
	if !found {
		t.Fatalf("the receipt does not record the console tail's archive: %+v", r.Archived)
	}
}

// TestM5ConsoleTailRefusesAtPlan: plan fails closed when the tail is absent
// (W3⁗'s create opens it before W6, so a missing tail is not the bound
// state) or holds anything the tail does not make, and writes no manifest.
func TestM5ConsoleTailRefusesAtPlan(t *testing.T) {
	own := HelperConsole + "/" + consoleOwner
	log := own + "/" + consoleSource + ".log"
	for _, c := range []struct {
		name string
		edit func(mf *m5Fixture)
		want string
	}{
		{"absent", func(mf *m5Fixture) { os.RemoveAll(mf.env.path(HelperConsoleRoot)) }, "required installation path missing: " + HelperConsoleRoot},
		{"only the parent (no console/)", func(mf *m5Fixture) { os.RemoveAll(mf.env.path(HelperConsole)) }, "helper console tail path missing"},
		{"a file instead of the tree", func(mf *m5Fixture) {
			os.RemoveAll(mf.env.path(HelperConsoleRoot))
			mf.chown(mf.fileAt(HelperConsoleRoot, "x"), 0, NodeGID)
		}, "shape"},
		{"a foreign file beside console/", func(mf *m5Fixture) { mf.chown(mf.fileAt(HelperConsoleRoot+"/notes", "x"), 0, NodeGID) }, "shape"},
		{"an unknown owner name", func(mf *m5Fixture) {
			mf.dir(HelperConsole+"/owner", 0o700)
			mf.chown(HelperConsole+"/owner", 0, NodeGID)
		}, "shape"},
		{"a .log.2", func(mf *m5Fixture) { mf.chown(mf.fileAt(own+"/"+consoleSource+".log.2", "x"), 0, NodeGID) }, "shape"},
		{"a 0644 tail", func(mf *m5Fixture) { os.Chmod(mf.env.path(log), 0o644) }, "shape"},
		{"a 0755 parent", func(mf *m5Fixture) { os.Chmod(mf.env.path(HelperConsoleRoot), 0o755) }, "shape"},
		{"an oversized tail", func(mf *m5Fixture) { mf.file(log, strings.Repeat("x", consoleTailFileBytes+1), 0o600) }, "shape"},
		{"a node-owned tail", func(mf *m5Fixture) { mf.chown(log, NodeUID, NodeGID) }, "foreign owner"},
		// The helper's group is 61002: a root:root path is not the tail's.
		{"a root:root tail", func(mf *m5Fixture) { mf.chown(log, 0, 0) }, "foreign owner"},
		{"a root:root parent", func(mf *m5Fixture) { mf.chown(HelperConsoleRoot, 0, 0) }, "foreign owner"},
		{"a symlinked tail", func(mf *m5Fixture) {
			os.Remove(mf.env.path(log))
			os.Symlink("/etc/shadow", mf.env.path(log))
			mf.chown(log, 0, NodeGID)
		}, "symlink"},
		{"a hardlinked tail", func(mf *m5Fixture) {
			os.Link(mf.env.path(log), mf.env.path(own+"/"+consoleRefused+".log.1"))
		}, "hardlinked"},
		{"five runtimes", func(mf *m5Fixture) {
			for i := 0; i < 2; i++ {
				mf.chown(mf.fileAt(fmt.Sprintf("%s/%032x.log", own, i+7), "x"), 0, NodeGID)
			}
		}, "more than the tail keeps"},
	} {
		t.Run(c.name, func(t *testing.T) {
			mf := newM5Fixture(t)
			c.edit(mf)
			if _, _, err := mf.planM5(); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("plan: %v (want %q)", err, c.want)
			}
			if ok, _ := exists(mf.env.path(StateDir + "/" + manifestName)); ok {
				t.Fatal("a refused plan wrote a manifest")
			}
		})
	}
}

// TestM5ConsoleTailChangedAfterPlanRefuses: the tail is exact. Nothing runs
// a guest at W6, so any change after plan (a byte appended, a runtime added,
// the tree removed) refuses at 06-paths-settled, before the database step
// and before anything is renamed; the tail stays where it was.
func TestM5ConsoleTailChangedAfterPlanRefuses(t *testing.T) {
	log := HelperConsole + "/" + consoleOwner + "/" + consoleSource + ".log"
	for _, c := range []struct {
		name string
		edit func(mf *m5Fixture)
		want string
	}{
		{"a byte appended", func(mf *m5Fixture) {
			f, _ := os.OpenFile(mf.env.path(log), os.O_APPEND|os.O_WRONLY, 0)
			f.WriteString("x")
			f.Close()
		}, "installation path changed since plan: " + HelperConsoleRoot},
		{"a runtime added", func(mf *m5Fixture) {
			mf.chown(mf.fileAt(HelperConsole+"/base/"+consoleSuccessor+".log", ""), 0, NodeGID)
		}, "installation path changed since plan: " + HelperConsoleRoot},
		{"the tree removed", func(mf *m5Fixture) { os.RemoveAll(mf.env.path(HelperConsoleRoot)) }, HelperConsoleRoot},
	} {
		t.Run(c.name, func(t *testing.T) {
			mf := newM5Fixture(t)
			sha := mf.mustPlan()
			c.edit(mf)
			_, err := mf.apply(sha)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("apply: %v (want %q)", err, c.want)
			}
			if ok, _ := exists(mf.env.path(Anchors[2] + "/" + consoleTailArchive)); ok {
				t.Fatal("the tail was archived after a refusal")
			}
			for _, p := range []string{InstallState, ConfigRoot} {
				if ok, _ := exists(mf.env.path(p)); !ok {
					t.Fatalf("%s was moved after a refusal", p)
				}
			}
		})
	}
}
