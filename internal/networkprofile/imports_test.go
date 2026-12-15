package networkprofile_test

import (
	"go/build"
	"path/filepath"
	"strings"
	"testing"
)

// AND-07: guestprotocol reaches checkpoint via androidops and guestfilestream.
// Keep the shared network profile usable without importing guest execution,
// including Linux-only dependencies when the test runs on a Mac.
func TestCheckpointNetworkProfileImportBoundary(t *testing.T) {
	const module = "github.com/shapehost/shapebox/"
	ctx := build.Default
	ctx.GOOS, ctx.GOARCH, ctx.CgoEnabled = "linux", "amd64", false
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	var visit func(string)
	visit = func(rel string) {
		if seen[rel] {
			return
		}
		seen[rel] = true
		pkg, err := ctx.ImportDir(filepath.Join(root, rel), 0)
		if err != nil {
			t.Fatal(rel, err)
		}
		for _, path := range pkg.Imports {
			next, local := strings.CutPrefix(path, module)
			if !local {
				continue
			}
			switch next {
			case "internal/guestprotocol", "internal/androidops", "internal/guestfilestream":
				t.Errorf("AND-07: %s imports %s below checkpoint", rel, next)
			default:
				visit(next)
			}
		}
	}
	visit("internal/checkpoint")
	if !seen["internal/networkprofile"] {
		t.Fatal("checkpoint dependency walk missed the shared network profile")
	}
}
