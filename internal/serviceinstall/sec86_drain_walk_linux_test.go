//go:build linux

package serviceinstall

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostpath/hostpathtest"
	"golang.org/x/sys/unix"
)

// SEC-86: walkWorkspace opens each directory with RESOLVE_NO_SYMLINKS, not
// only RESOLVE_BENEATH. A listed directory is exchanged, while the workspace
// is walked, with a relative symlink to a copy beneath the workspace
// (RESOLVE_BENEATH alone would follow it). The genuine directory is empty and
// the copy holds a marker; no walk may visit the marker under the genuine
// directory's name. The callback refuses a listed symlink as the drain does.
func TestSEC86WalkRefusesSymlinkBeneathWorkspace(t *testing.T) {
	workspace := hostpathtest.NewRoot(t)
	dir := filepath.Join(workspace, "a")
	for _, p := range []string{dir, filepath.Join(workspace, "a-copy")} {
		if err := os.Mkdir(p, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(workspace, "a-copy", "marker"), []byte("copy\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	alt := filepath.Join(filepath.Dir(workspace), "alt")
	if err := os.Symlink("a-copy", alt); err != nil {
		t.Fatal(err)
	}
	walk := func() (bool, error) {
		followed := false
		err := walkWorkspace(workspace, func(path string, d fs.DirEntry, _ *os.File, e error) error {
			if e != nil {
				return e
			}
			if d.Type()&os.ModeSymlink != 0 {
				return ErrRecoveryRequired
			}
			if path == filepath.Join(dir, "marker") {
				followed = true
			}
			return nil
		})
		return followed, err
	}
	if followed, err := walk(); err != nil || followed {
		t.Fatalf("control: %v %v", followed, err)
	}
	if bad := hostpathtest.ExchangeLoop(t, dir, alt, 2*time.Second, func() string {
		if followed, _ := walk(); followed {
			return "walked the copy through a symlink beneath the workspace"
		}
		return ""
	}); bad != "" {
		t.Fatal(bad)
	}
}

// SEC-86: the drain reads the stopped status below the owner's persistent
// directory opened once by descriptor, every open one component. The genuine
// persistent directory holds a status the drain refuses; a copy beside it holds
// the valid one. While the drain verifies the guest file journal, the
// persistent directory is exchanged with a relative symlink to the copy
// (beneath the owner, so RESOLVE_BENEATH alone would follow it). The drain
// must never accept the copy.
func TestSEC86DrainStoppedStatusRefusesSymlinkBeneathOwner(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the drain's path checks need root-owned records")
	}
	fx := sec65DrainedWorkspace("stopped")(t)
	persistent := filepath.Dir(fx.Target)
	owner := filepath.Dir(persistent)
	copyDir := filepath.Join(owner, "persistent-copy")
	if err := os.Mkdir(copyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	valid, err := os.ReadFile(fx.Target)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(copyDir, filepath.Base(fx.Target)), valid, 0o600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(fx.Target, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	drained := func() error {
		dir, err := os.OpenFile(owner, os.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
		if err != nil {
			return err
		}
		defer dir.Close()
		return forwardingGuestFilesDrained(context.Background(), owner, dir, nil)
	}
	if err = drained(); err == nil {
		t.Fatal("control: the genuine status was accepted")
	}
	// The copy is accepted in the genuine directory's place.
	if err = unix.Renameat2(unix.AT_FDCWD, persistent, unix.AT_FDCWD, copyDir, unix.RENAME_EXCHANGE); err != nil {
		t.Fatal(err)
	}
	err = drained()
	if e := unix.Renameat2(unix.AT_FDCWD, persistent, unix.AT_FDCWD, copyDir, unix.RENAME_EXCHANGE); e != nil {
		t.Fatal(e)
	}
	if err != nil {
		t.Fatalf("control: the copy in place was refused: %v", err)
	}
	alt := filepath.Join(filepath.Dir(fx.Root), "alt")
	if err = os.Symlink("persistent-copy", alt); err != nil {
		t.Fatal(err)
	}
	if bad := hostpathtest.ExchangeLoop(t, persistent, alt, 2*time.Second, func() string {
		if drained() == nil {
			return "accepted the stopped status through a symlink beneath the owner"
		}
		return ""
	}); bad != "" {
		t.Fatal(bad)
	}
}

// openDescriptors counts this process's open descriptors.
func openDescriptors(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	return len(entries)
}

// SEC-86: the walk and the guest file verifier close every descriptor they
// open, on success and on refusal.
func TestSEC86DrainClosesDescriptors(t *testing.T) {
	workspace := hostpathtest.NewRoot(t)
	for _, p := range []string{"a", "a/b", "a/b/c", "d"} {
		if err := os.Mkdir(filepath.Join(workspace, p), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	walk := func(stop string) error {
		return walkWorkspace(workspace, func(path string, _ fs.DirEntry, _ *os.File, e error) error {
			if e != nil {
				return e
			}
			if stop != "" && path == filepath.Join(workspace, stop) {
				return ErrRecoveryRequired
			}
			return nil
		})
	}
	checks := map[string]func() error{
		"walk":         func() error { return walk("") },
		"walk-refused": func() error { return walk("a/b/c") },
	}
	if os.Geteuid() == 0 {
		fx := sec65DrainedWorkspace("stopped")(t)
		checks["drain"] = func() error { return drainedWorkspace(context.Background(), fx.Root) }
	}
	for name, check := range checks {
		check()
		before := openDescriptors(t)
		for range 20 {
			check()
		}
		if after := openDescriptors(t); after != before {
			t.Errorf("%s: %d descriptors open before, %d after", name, before, after)
		}
	}
	if err := walk(""); err != nil {
		t.Fatalf("control walk: %v", err)
	}
	if err := walk("a/b/c"); err != ErrRecoveryRequired {
		t.Fatalf("control refusal: %v", err)
	}
}
