package hostpath_test

import (
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestHostPathTestHarnessImportedOnlyByTests keeps the configPackages
// exemption for hostpath/hostpathtest honest: the harness builds joins below
// a test's own temporary layout and is classified category (a) on that
// basis, which holds only while no product (non-_test.go) file imports it.
func TestHostPathTestHarnessImportedOnlyByTests(t *testing.T) {
	const harness = "github.com/shapehost/shapebox/internal/hostpath/hostpathtest"
	root := filepath.Join("..", "..")
	harnessDir := filepath.Join(root, "internal", "hostpath", "hostpathtest")
	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			name := d.Name()
			if path == harnessDir || name == "vendor" || name == "testdata" || name == "node_modules" || (strings.HasPrefix(name, ".") && path != root) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, spec := range f.Imports {
			if p, _ := strconv.Unquote(spec.Path.Value); p == harness {
				t.Errorf("%s imports the test-only harness %s", path, harness)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
