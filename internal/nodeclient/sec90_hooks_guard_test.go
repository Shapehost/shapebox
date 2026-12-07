package nodeclient

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"
)

// SEC-90 slices 2 and 3: journalSyncHook, journalOpenedHook and
// stateRootOpenedHook are test seams. Each is declared once in a product
// file without a value, and no product file assigns one or takes its
// address, so each stays nil outside the tests. A product file that
// installs a hook fails here.
func TestSEC90JournalHooksSeamIsOnlyInstalledByTests(t *testing.T) {
	hooks := map[string]bool{"journalSyncHook": true, "journalOpenedHook": true, "stateRootOpenedHook": true}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	declared := map[string]int{}
	fset := token.NewFileSet()
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.ValueSpec:
				for _, id := range n.Names {
					if hooks[id.Name] {
						declared[id.Name]++
						if len(n.Values) != 0 {
							t.Errorf("%s: %s is declared with a value", fset.Position(id.Pos()), id.Name)
						}
					}
				}
			case *ast.AssignStmt:
				for _, lhs := range n.Lhs {
					if id, ok := lhs.(*ast.Ident); ok && hooks[id.Name] {
						t.Errorf("%s: a product file assigns %s", fset.Position(id.Pos()), id.Name)
					}
				}
			case *ast.UnaryExpr:
				if id, ok := n.X.(*ast.Ident); ok && n.Op == token.AND && hooks[id.Name] {
					t.Errorf("%s: a product file takes the address of %s", fset.Position(id.Pos()), id.Name)
				}
			}
			return true
		})
	}
	for name := range hooks {
		if declared[name] != 1 {
			t.Errorf("%s is declared %d times in product files, want 1", name, declared[name])
		}
	}
}
