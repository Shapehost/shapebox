package transitiontest

import (
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestOnlyTestsImportTransitionFixtures keeps the fixture builders of this
// package and admissiontest out of product binaries: they build receipts
// that pass the CP's self-consistency checks without host evidence (SEC-63),
// so only _test.go files and these packages themselves may import them
// (#661 review).
func TestOnlyTestsImportTransitionFixtures(t *testing.T) {
	const fixtures = "github.com/shapehost/shapebox/internal/transitiontest"
	root, e := filepath.Abs(filepath.Join("..", ".."))
	if e != nil {
		t.Fatal(e)
	}
	own := filepath.Join(root, "internal", "transitiontest")
	files := 0
	e = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path != root && (strings.HasPrefix(d.Name(), ".") || d.Name() == "vendor" || d.Name() == "testdata" || d.Name() == "node_modules") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") || strings.HasPrefix(path, own+string(filepath.Separator)) {
			return nil
		}
		files++
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, spec := range f.Imports {
			p, _ := strconv.Unquote(spec.Path.Value)
			if p == fixtures || strings.HasPrefix(p, fixtures+"/") {
				rel, _ := filepath.Rel(root, path)
				t.Errorf("%s imports %s: fixture builders are for tests only", rel, p)
			}
		}
		return nil
	})
	if e != nil {
		t.Fatal(e)
	}
	if files < 100 {
		t.Fatalf("walked %d non-test Go files under %s; want the whole module", files, root)
	}
}
