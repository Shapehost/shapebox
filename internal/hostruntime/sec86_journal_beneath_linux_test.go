//go:build linux

package hostruntime

import (
	"os"
	"path/filepath"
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
