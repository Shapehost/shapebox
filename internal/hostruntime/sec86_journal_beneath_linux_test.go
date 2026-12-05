//go:build linux

package hostruntime

import (
	"os"
	"path/filepath"
	"runtime/debug"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/hostpath/hostpathtest"
)

// SEC-86: the journal directory is opened with RESOLVE_NO_SYMLINKS, not only
// RESOLVE_BENEATH. The pool directory is exchanged, while the pool is read,
// with a relative symlink to a copy that holds a claim and stays beneath the
// workspace (RESOLVE_BENEATH alone would follow it); the genuine directory is
// empty. No read may return the copy's claim.
func TestSEC86PoolRefusesSymlinkBeneathWorkspace(t *testing.T) {
	fx := sec65PoolReader(t)
	root := fx.Root
	dir := filepath.Join(root, "persistent-network")
	if err := os.Rename(dir, filepath.Join(root, "persistent-network-copy")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	alt := filepath.Join(filepath.Dir(root), "alt")
	if err := os.Symlink("persistent-network-copy", alt); err != nil {
		t.Fatal(err)
	}
	if records, err := readPool(root); err != nil || len(records) != 0 {
		t.Fatalf("control: %v %v", records, err)
	}
	if bad := hostpathtest.ExchangeLoop(t, dir, alt, 2*time.Second, func() string {
		if records, err := readPool(root); err == nil && len(records) != 0 {
			return "read the copy's claim through a symlink beneath the workspace"
		}
		return ""
	}); bad != "" {
		t.Fatal(bad)
	}
}

// SEC-86: every helper journal reader closes the root and journal directory
// descriptors it opens, on success and on refusal (the record replaced by a
// symlink). The garbage collector is off while descriptors are counted, so
// an *os.File left to its finalizer counts as a leak.
func TestSEC86HelperReadersCloseDescriptors(t *testing.T) {
	open := func() int {
		entries, err := os.ReadDir("/proc/self/fd")
		if err != nil {
			t.Fatal(err)
		}
		return len(entries)
	}
	for _, r := range append(sec65Readers(), sec82Readers()...) {
		t.Run(r.Name, func(t *testing.T) {
			if r.NeedsRoot && os.Geteuid() != 0 {
				t.Skip("reader requires root")
			}
			fx := r.Build(t)
			moved := fx.Target + ".sec86-moved"
			refused := func() error {
				if err := os.Rename(fx.Target, moved); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(moved, fx.Target); err != nil {
					t.Fatal(err)
				}
				err := fx.Read()
				if e := os.Remove(fx.Target); e != nil {
					t.Fatal(e)
				}
				if e := os.Rename(moved, fx.Target); e != nil {
					t.Fatal(e)
				}
				if err == nil {
					t.Fatal("read a symlinked record")
				}
				return nil
			}
			for name, read := range map[string]func() error{"read": fx.Read, "refused": refused} {
				if err := read(); err != nil {
					t.Fatalf("%s control: %v", name, err)
				}
				gc := debug.SetGCPercent(-1)
				before := open()
				for range 20 {
					if err := read(); err != nil {
						t.Fatalf("%s: %v", name, err)
					}
				}
				after := open()
				debug.SetGCPercent(gc)
				if after > before {
					t.Errorf("%s: %d descriptors open before 20 reads, %d after", name, before, after)
				}
			}
		})
	}
}
