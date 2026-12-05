//go:build linux

package serviceinstall

import (
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/hostpath/hostpathtest"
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
