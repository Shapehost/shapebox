//go:build linux

package hostruntime

// SEC-16 adversarial cases for the guest console tail (CKP-12, #663):
// <consoleDiagnosticsRoot>/<owner>/<runtime>.log. The runtime identifier is a
// category (c) entry parameter (PersistentFleet.Start's id); the owner is the
// last element of the fleet workspace. openConsoleTail is the tail's only
// entry point (persistentRun calls it after the fleet has validated both), so
// the hostile set is fed to it directly. A refusal is a nil tail; nothing may
// be created below the temporary base, and no sentinel beside the diagnostics
// root may be created, changed, deleted, opened or read, also when symlinks
// to the sentinels are planted at every name the tail opens, renames or
// prunes.

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/hostpath/hostpathtest"
	"golang.org/x/sys/unix"
)

func sec16ConsoleRoot(t *testing.T, l *hostpathtest.Layout) string {
	t.Helper()
	root := filepath.Join(l.Root, "console")
	old := consoleDiagnosticsRoot
	consoleDiagnosticsRoot = root
	t.Cleanup(func() { consoleDiagnosticsRoot = old })
	return root
}

// sec16RelLink plants link -> target as a relative symlink.
func sec16RelLink(t *testing.T, target, link string) {
	t.Helper()
	rel, err := filepath.Rel(filepath.Dir(link), target)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(rel, link); err != nil {
		t.Fatal(err)
	}
}

func TestSEC16ConsoleTailRefusesHostileRuntimeIDs(t *testing.T) {
	l := hostpathtest.NewLayout(t)
	defer l.Close()
	sec16ConsoleRoot(t, l)
	l.Arm(t)
	for _, workspace := range []string{fleetWorkspace(tailOwner), "/srv/single-profile"} {
		for _, c := range hostpathtest.Components() {
			if tail := openConsoleTail(workspace, c.Value); tail != nil {
				t.Errorf("openConsoleTail(%s, %s %q) = %s, want refusal", workspace, c.Name, c.Value, tail.path)
			}
			l.Check(t, "runtime "+c.Name)
		}
	}
}

// A hostile owner element (appended to a fleet directory without cleaning)
// never names a directory outside the diagnostics root: it is refused; or the
// workspace is not directly below a "fleet" directory and the tail is the
// non-fleet "base" tail; or the workspace cleans to the fleet workspace of the
// valid owner itself ("//<id>", "./<id>") and the tail is that owner's.
func TestSEC16ConsoleTailRefusesHostileOwners(t *testing.T) {
	l := hostpathtest.NewLayout(t)
	defer l.Close()
	root := sec16ConsoleRoot(t, l)
	l.Arm(t)
	for _, c := range hostpathtest.Components() {
		for _, fleet := range []string{"/srv/ws/fleet", filepath.Join(l.Root, "fleet")} {
			workspace := fleet + "/" + c.Value
			tail := openConsoleTail(workspace, tailRuntime)
			if tail != nil {
				dir := filepath.Dir(tail.path)
				sameOwner := dir == filepath.Join(root, hostpathtest.ValidID) && filepath.Clean(workspace) == filepath.Join(fleet, hostpathtest.ValidID)
				if dir != filepath.Join(root, "base") && !sameOwner {
					t.Errorf("openConsoleTail(%s %q) opened %s, want refusal, the base tail or the valid owner's tail", c.Name, workspace, tail.path)
				}
				tail.write([]byte("guest bytes\n"))
			}
			l.CheckOutside(t, "owner "+c.Name)
		}
	}
	entries, err := os.ReadDir(root)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Name() != "base" && e.Name() != hostpathtest.ValidID {
			t.Errorf("hostile owner created %s below the diagnostics root", e.Name())
		}
	}
}

// TestSEC16ConsoleTailDoesNotFollowPlantedLinks plants symlinks to the
// sentinels at the diagnostics root, the owner directory, the tail file, the
// rotated half and every name the runtime and owner pruning enumerates.
func TestSEC16ConsoleTailDoesNotFollowPlantedLinks(t *testing.T) {
	ids := func(prefix string, n int) []string {
		var out []string
		for i := 0; i < n; i++ {
			out = append(out, fmt.Sprintf("%s%024x", prefix, i))
		}
		return out
	}
	mkdir := func(t *testing.T, dirs ...string) {
		for _, d := range dirs {
			if err := os.Mkdir(d, 0o700); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, c := range []struct {
		name  string
		plant func(t *testing.T, l *hostpathtest.Layout, root string)
		// opens reports whether the tail is expected to open; either way no
		// sentinel may be touched.
		opens bool
	}{
		{"diagnostics root", func(t *testing.T, l *hostpathtest.Layout, root string) {
			sec16RelLink(t, l.Outside, root)
		}, false},
		{"owner directory", func(t *testing.T, l *hostpathtest.Layout, root string) {
			mkdir(t, root)
			sec16RelLink(t, filepath.Join(l.Outside, hostpathtest.ValidID), filepath.Join(root, tailOwner))
		}, false},
		{"tail file", func(t *testing.T, l *hostpathtest.Layout, root string) {
			mkdir(t, root, filepath.Join(root, tailOwner))
			sec16RelLink(t, filepath.Join(l.Outside, "secret"), filepath.Join(root, tailOwner, tailRuntime+".log"))
		}, false},
		{"rotated half", func(t *testing.T, l *hostpathtest.Layout, root string) {
			mkdir(t, root, filepath.Join(root, tailOwner))
			if err := os.WriteFile(filepath.Join(root, tailOwner, tailRuntime+".log"), []byte("earlier\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			sec16RelLink(t, filepath.Join(l.Outside, "secret"), filepath.Join(root, tailOwner, tailRuntime+".log.1"))
		}, true},
		{"pruned runtimes", func(t *testing.T, l *hostpathtest.Layout, root string) {
			mkdir(t, root, filepath.Join(root, tailOwner))
			for _, id := range ids("aaaaaaaa", consoleTailRuntimesPerOwner+3) {
				for _, suffix := range []string{".log", ".log.1"} {
					sec16RelLink(t, filepath.Join(l.Outside, "secret"), filepath.Join(root, tailOwner, id+suffix))
				}
			}
		}, true},
		{"pruned owners", func(t *testing.T, l *hostpathtest.Layout, root string) {
			mkdir(t, root)
			for _, owner := range append(ids("bbbbbbbb", consoleTailOwners+3), "base") {
				sec16RelLink(t, filepath.Join(l.Outside, hostpathtest.ValidID), filepath.Join(root, owner))
			}
		}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			l := hostpathtest.NewLayout(t)
			defer l.Close()
			root := sec16ConsoleRoot(t, l)
			c.plant(t, l, root)
			l.Arm(t)
			tail := openConsoleTail(fleetWorkspace(tailOwner), tailRuntime)
			if (tail != nil) != c.opens {
				t.Errorf("tail opened = %v, want %v", tail != nil, c.opens)
			}
			if tail != nil {
				// Enough bytes to rotate twice: rename over the rotated half
				// and recreate the tail file.
				tail.write(bytes.Repeat([]byte("g"), consoleTailFileBytes-1))
				tail.write(bytes.Repeat([]byte("h"), consoleTailFileBytes-1))
				if tail.disabled {
					t.Error("tail disabled by a planted link it should have replaced or ignored")
				}
				if !strings.HasPrefix(tail.path, root+string(filepath.Separator)) {
					t.Errorf("tail %s outside the diagnostics root", tail.path)
				}
				// A link planted at the live tail name after open disables the
				// tail; it is never written through. (One byte, so the write
				// appends instead of rotating the link away.)
				if err := os.Remove(tail.path); err != nil {
					t.Fatal(err)
				}
				sec16RelLink(t, filepath.Join(l.Outside, "secret"), tail.path)
				l.Arm(t)
				tail.write([]byte("i"))
				if !tail.disabled {
					t.Error("tail kept writing after its file became a symlink")
				}
			}
			l.CheckOutside(t, c.name)
			// The planted links themselves are never removed by pruning: only
			// regular files and directories the tail created are.
			var st unix.Stat_t
			switch c.name {
			case "pruned runtimes":
				if err := unix.Lstat(filepath.Join(root, tailOwner, "aaaaaaaa"+fmt.Sprintf("%024x", 0)+".log"), &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFLNK {
					t.Error("pruning removed or replaced a planted runtime link")
				}
			case "pruned owners":
				if err := unix.Lstat(filepath.Join(root, "base"), &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFLNK {
					t.Error("pruning removed or replaced a planted owner link")
				}
			}
		})
	}
}

// TestSEC16ConsoleTailRefusesPlantedParentLink plants a symlink to a sentinel
// directory as a parent of the diagnostics root. The tail is refused before
// anything is created through the link (#655 review: the parent check used to
// run after MkdirAll and mkdir, which left directories at the link target).
func TestSEC16ConsoleTailRefusesPlantedParentLink(t *testing.T) {
	for _, below := range []string{"console", filepath.Join("missing", "console")} {
		t.Run(below, func(t *testing.T) {
			l := hostpathtest.NewLayout(t)
			defer l.Close()
			link := filepath.Join(l.Root, "parent")
			sec16RelLink(t, filepath.Join(l.Outside, "dir"), link)
			old := consoleDiagnosticsRoot
			consoleDiagnosticsRoot = filepath.Join(link, below)
			t.Cleanup(func() { consoleDiagnosticsRoot = old })
			l.Arm(t)
			if tail := openConsoleTail(fleetWorkspace(tailOwner), tailRuntime); tail != nil {
				t.Errorf("openConsoleTail below a planted parent link = %s, want refusal", tail.path)
			}
			l.Check(t, "parent link "+below)
		})
	}
}
