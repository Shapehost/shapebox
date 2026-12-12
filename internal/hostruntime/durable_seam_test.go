package hostruntime

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// Production code must never install the test-only journal seam or the
// fleet's test-only manager hook.
func TestHostruntimeDurableSeamIsOnlyInstalledByTests(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	if len(files) < 100 {
		t.Fatalf("run from the package directory (found %d files)", len(files))
	}
	testOnlyHooks := map[string]bool{"durableHook": true, "fleetManagerHook": true}
	fset := token.NewFileSet()
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			var targets []ast.Expr
			switch a := n.(type) {
			case *ast.AssignStmt:
				targets = a.Lhs
			case *ast.ValueSpec:
				for i, id := range a.Names {
					if testOnlyHooks[id.Name] && i < len(a.Values) {
						t.Errorf("%s initialises %s", fset.Position(a.Pos()), id.Name)
					}
				}
			case *ast.UnaryExpr:
				if id, ok := a.X.(*ast.Ident); ok && a.Op == token.AND && testOnlyHooks[id.Name] {
					t.Errorf("%s takes the address of %s", fset.Position(a.Pos()), id.Name)
				}
			}
			for _, lhs := range targets {
				if id, ok := lhs.(*ast.Ident); ok && testOnlyHooks[id.Name] {
					t.Errorf("%s assigns %s", fset.Position(n.Pos()), id.Name)
				}
			}
			return true
		})
	}
	if durableHook != nil || fleetManagerHook != nil {
		t.Fatal("seam installed at package initialisation")
	}
}

// With no hook installed every wrapper is exactly the original call.
func TestHostruntimeDurableSeamDefaultPathIsPassThrough(t *testing.T) {
	if durableHook != nil {
		t.Fatal("hook installed")
	}
	f, err := os.CreateTemp(t.TempDir(), "seam")
	if err != nil {
		t.Fatal(err)
	}
	if w, ok := durableWriter(f, "x").(*os.File); !ok || w != f {
		t.Fatal("default writer is not the file itself")
	}
	if n, e := durableWriteAt(f, []byte("abc"), 0, "x"); n != 3 || e != nil {
		t.Fatal(n, e)
	}
	if e := durableTruncate(f, 1, "x"); e != nil {
		t.Fatal(e)
	}
	if st, _ := f.Stat(); st.Size() != 1 {
		t.Fatal("truncate did not run")
	}
	if e := durableSyncFile(f, "x"); e != nil {
		t.Fatal(e)
	}
	f.Close()
	if a, b := durableSyncFile(f, "x"), f.Sync(); a == nil || a.Error() != b.Error() {
		t.Fatalf("closed-file sync changed: %v vs %v", a, b)
	}
	if a, b := durableSyncDirFile(f, "x"), f.Sync(); a == nil || a.Error() != b.Error() {
		t.Fatalf("closed directory-file sync changed: %v vs %v", a, b)
	}
	if a, b := durableSyncDir(-1, "x"), unix.Fsync(-1); a != b {
		t.Fatalf("directory sync changed: %v vs %v", a, b)
	}
	want := errors.New("namespace result")
	ran := false
	if e := durableNamespace("rename", "x", func() error { ran = true; return want }); e != want || !ran {
		t.Fatal("namespace wrapper changed the call", e)
	}
	if unlinkKind(unix.AT_REMOVEDIR) != "rmdir" || unlinkKind(0) != "unlink" {
		t.Fatal("unlink kind")
	}
}

// An observing hook sees each boundary exactly once before and once after, and
// an injected result replaces the call's result without changing the call.
func TestHostruntimeDurableSeamHookOrderAndInjection(t *testing.T) {
	var seen []string
	durableHook = func(op durableOp) error {
		seen = append(seen, op.Kind+":"+op.Label+map[bool]string{false: ":before", true: ":after"}[op.Done])
		if op.Done && op.Label == "inject-after" {
			return unix.EIO
		}
		if !op.Done && op.Label == "inject-before" {
			return unix.ENOSPC
		}
		return nil
	}
	defer func() { durableHook = nil }()
	ran := 0
	if e := durableNamespace("unlink", "plain", func() error { ran++; return nil }); e != nil {
		t.Fatal(e)
	}
	if e := durableNamespace("unlink", "inject-after", func() error { ran++; return nil }); e != unix.EIO {
		t.Fatal("ambiguous commit not reported", e)
	}
	if e := durableNamespace("unlink", "inject-before", func() error { ran++; return nil }); e != unix.ENOSPC {
		t.Fatal("suppressed operation not reported", e)
	}
	if ran != 2 {
		t.Fatal("suppressed operation ran", ran)
	}
	want := []string{"unlink:plain:before", "unlink:plain:after", "unlink:inject-after:before", "unlink:inject-after:after", "unlink:inject-before:before"}
	if strings.Join(seen, ",") != strings.Join(want, ",") {
		t.Fatal(seen)
	}
}
