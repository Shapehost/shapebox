package nodeteardown

import (
	"go/build"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const module = "github.com/shapehost/shapebox/"

var frozenTools = []string{"internal/d03teardown", "internal/m3teardown", "internal/m3purge", "internal/m5purge"}

// deps returns every module-internal package dir reachable from dir
// (GOOS=linux, tests excluded).
func deps(t *testing.T, repo, dir string) map[string]bool {
	t.Helper()
	ctx := build.Default
	ctx.GOOS = "linux"
	seen := map[string]bool{}
	var visit func(rel string)
	visit = func(rel string) {
		if seen[rel] {
			return
		}
		seen[rel] = true
		pkg, err := ctx.ImportDir(filepath.Join(repo, rel), 0)
		if err != nil {
			if _, ok := err.(*build.NoGoError); ok {
				return
			}
			t.Fatal(rel, err)
		}
		for _, imp := range pkg.Imports {
			if strings.HasPrefix(imp, module) {
				visit(strings.TrimPrefix(imp, module))
			}
		}
	}
	visit(dir)
	return seen
}

// TestImportIsolation (design §4): the generic planner never imports a
// one-run teardown or purge tool, and none of them imports it.
func TestImportIsolation(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	repo := filepath.Clean(filepath.Join(wd, "..", ".."))
	mine := deps(t, repo, "internal/nodeteardown")
	if !mine["internal/serviceinstall"] {
		t.Fatal("dependency walk lost packages")
	}
	for _, tool := range frozenTools {
		if mine[tool] {
			t.Fatal("nodeteardown imports frozen tool", tool)
		}
		if deps(t, repo, tool)["internal/nodeteardown"] {
			t.Fatal(tool, "imports nodeteardown")
		}
	}
}
