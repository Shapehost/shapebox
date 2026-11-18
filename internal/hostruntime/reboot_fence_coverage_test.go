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

// TestOwnerLocksApplyRebootRecoveryFence keeps every owner-workspace lock on
// the fenced path. A retained reboot-recovery registry entry must refuse each
// ordinary owner writer, including paths added after the fence was introduced
// (checkpoint transitions, ordinary resume recovery/disposal/cleanup and
// retained peers). Only fleet-directory locks and the fenced helper itself may
// call persistentLock directly; fleet construction applies the fence itself.
func TestOwnerLocksApplyRebootRecoveryFence(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	allowedArgs := map[string]bool{"dir": true, "f.dir": true}
	checked := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, name, raw, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil || fn.Name.Name == "persistentProfileLock" || fn.Name.Name == "persistentLock" {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				id, ok := call.Fun.(*ast.Ident)
				if !ok || id.Name != "persistentLock" || len(call.Args) != 1 {
					return true
				}
				checked++
				arg := string(raw[fset.Position(call.Args[0].Pos()).Offset:fset.Position(call.Args[0].End()).Offset])
				if !allowedArgs[arg] {
					t.Errorf("%s:%s locks %s without the reboot recovery fence; use persistentProfileLock", fset.Position(call.Pos()), fn.Name.Name, arg)
				}
				return true
			})
		}
	}
	if checked == 0 {
		t.Fatal("no direct persistentLock calls found; scanner is stale")
	}
}
