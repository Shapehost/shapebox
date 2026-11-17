package androidruntime

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// No control-plane, node or host package may name an ADB port or the ADB
// binary: ADB is reachable only from guest-side code (startup and the guest
// agent's readiness/actions), never forwarded by a CP or node route.
func TestADBReferencesAreGuestSideOnly(t *testing.T) {
	root, e := filepath.Abs("../..")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = os.Stat(filepath.Join(root, "go.mod")); e != nil {
		t.Skip("source-level scan requires the repository checkout")
	}
	pattern := regexp.MustCompile(`\b(5555|5037)\b|/usr/bin/adb|"adb"|adb (forward|reverse|connect|tcpip)`)
	allowed := map[string]bool{"internal/androidruntime": true, "internal/guestprotocol": true}
	seen := map[string]bool{}
	for _, top := range []string{"internal", "cmd"} {
		e = filepath.WalkDir(filepath.Join(root, top), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() && (d.Name() == "testdata" || d.Name() == "vendor") {
				return filepath.SkipDir
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			if pattern.Match(raw) {
				rel, _ := filepath.Rel(root, filepath.Dir(path))
				rel = filepath.ToSlash(rel)
				seen[rel] = true
				if !allowed[rel] {
					t.Errorf("ADB port or binary referenced outside guest-side code: %s", filepath.ToSlash(path[len(root)+1:]))
				}
			}
			return nil
		})
		if e != nil {
			t.Fatal(e)
		}
	}
	if !seen["internal/androidruntime"] || !seen["internal/guestprotocol"] {
		t.Fatal("scan did not observe the guest-side ADB users", seen)
	}
}
