package hostruntime

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestCheckpointColdDiskCloneSeamIsReflinkInProduct pins the CKP-100 test
// seam checkpointColdDiskClone: in product code it is declared once, as
// exactly unix.IoctlFileClone, in an untagged-beyond-linux file, and no
// product file assigns it, takes its address or does anything but call it.
// Only _test.go files may substitute the byte copy that the ext4/tmpfs lab
// fixtures need; a silent byte-copy fallback in the product would change cold
// disk semantics.
func TestCheckpointColdDiskCloneSeamIsReflinkInProduct(t *testing.T) {
	reflinkSeamInProduct(t, "checkpointColdDiskClone", "checkpoint_cold_linux.go")
}

// TestSnapshotRestoreDiskCloneSeamIsReflinkInProduct pins the snapshot
// restore's clone seam (SEC-90 slice 5f fixtures) the same way: declared
// once as exactly unix.IoctlFileClone and only called in product code.
func TestSnapshotRestoreDiskCloneSeamIsReflinkInProduct(t *testing.T) {
	reflinkSeamInProduct(t, "snapshotRestoreDiskClone", "persistent_snapshot_linux.go")
}

// reflinkSeamInProduct checks the reflink seam declared in file.
func reflinkSeamInProduct(t *testing.T, seam, file string) {
	t.Helper()
	names, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	decls, calls := 0, 0
	for _, name := range names {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		f, err := parser.ParseFile(fset, name, src, parser.ParseComments)
		if err != nil {
			t.Fatal(err)
		}
		// Calls are counted from their Fun position; every other mention of
		// the identifier must be the single declaration.
		callFun := map[token.Pos]bool{}
		declName := map[token.Pos]bool{}
		ast.Inspect(f, func(n ast.Node) bool {
			switch v := n.(type) {
			case *ast.CallExpr:
				if id, ok := v.Fun.(*ast.Ident); ok && id.Name == seam {
					callFun[id.Pos()] = true
				}
			case *ast.ValueSpec:
				for i, id := range v.Names {
					if id.Name != seam {
						continue
					}
					declName[id.Pos()] = true
					decls++
					if name != file {
						t.Errorf("%s declares %s; only %s may", name, seam, file)
					}
					if v.Type != nil || len(v.Values) != len(v.Names) {
						t.Errorf("%s: %s must be declared as var %s = unix.IoctlFileClone", name, seam, seam)
						continue
					}
					sel, ok := v.Values[i].(*ast.SelectorExpr)
					pkg, pok := func() (*ast.Ident, bool) {
						if !ok {
							return nil, false
						}
						p, k := sel.X.(*ast.Ident)
						return p, k
					}()
					if !ok || !pok || pkg.Name != "unix" || sel.Sel.Name != "IoctlFileClone" {
						t.Errorf("%s: %s is not initialized to exactly unix.IoctlFileClone", name, seam)
					}
				}
			}
			return true
		})
		ast.Inspect(f, func(n ast.Node) bool {
			id, ok := n.(*ast.Ident)
			if !ok || id.Name != seam {
				return true
			}
			switch {
			case declName[id.Pos()]:
			case callFun[id.Pos()]:
				calls++
			default:
				t.Errorf("%s: product code uses %s other than by calling it (assignment, address or value)", fset.Position(id.Pos()), seam)
			}
			return true
		})
		if name == file {
			for _, cg := range f.Comments {
				for _, c := range cg.List {
					if strings.HasPrefix(c.Text, "//go:build") && strings.TrimSpace(strings.TrimPrefix(c.Text, "//go:build")) != "linux" {
						t.Errorf("%s carries build constraint %q; the reflink seam must not depend on a build tag", name, c.Text)
					}
				}
			}
			if strings.Contains(string(src), "Getenv") || strings.Contains(string(src), "LookupEnv") {
				t.Errorf("%s reads the environment; the reflink seam must not depend on it", name)
			}
		}
	}
	if decls != 1 || calls != 1 {
		t.Fatalf("%s: %d product declarations and %d product calls, want exactly 1 and 1", seam, decls, calls)
	}
}
