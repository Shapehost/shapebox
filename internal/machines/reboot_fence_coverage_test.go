package machines

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// rebootFenceExempt lists grant-signing functions that are intentionally not
// machine scoped by the reboot recovery fence.
var rebootFenceExempt = map[string]string{
	"AuthorizeQualificationProvenance": "node qualification provenance; no machine lineage",
	"authorizeReboot":                  "the recovery authority itself; validates the current fence",
	"AuthorizeRebootCollection":        "storage collection of a completed retirement (requires the fenced reboot_retired state) or of a cleaned ordinary owner (deleted, released, never fenced; no machine runtime remains)",
}

// TestEveryMachineGrantChecksRebootFence requires each control-plane function
// that signs an execution grant to reach rebootUnfenced (directly or through
// a store helper such as checkpointNode) before the first signing call. This
// keeps the CP half of the reboot fence complete as new grant paths are added.
func TestEveryMachineGrantChecksRebootFence(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	type body struct {
		block *ast.BlockStmt
		file  string
	}
	funcs := map[string]body{}
	fset := token.NewFileSet()
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && fn.Body != nil {
				funcs[fn.Name.Name] = body{fn.Body, name}
			}
		}
	}
	callee := func(call *ast.CallExpr) string {
		switch f := call.Fun.(type) {
		case *ast.Ident:
			return f.Name
		case *ast.SelectorExpr:
			return f.Sel.Name
		}
		return ""
	}
	signing := func(call *ast.CallExpr) bool {
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || !strings.HasPrefix(sel.Sel.Name, "Sign") {
			return false
		}
		inner, ok := sel.X.(*ast.SelectorExpr)
		return ok && inner.Sel.Name == "signer"
	}
	fenced := map[string]bool{"rebootUnfenced": true}
	for changed := true; changed; {
		changed = false
		for name, fn := range funcs {
			if fenced[name] {
				continue
			}
			ast.Inspect(fn.block, func(n ast.Node) bool {
				if call, ok := n.(*ast.CallExpr); ok && fenced[callee(call)] && !fenced[name] {
					fenced[name], changed = true, true
				}
				return true
			})
		}
	}
	// A signing helper that does not itself check the fence is accepted only
	// when every caller checks it before calling the helper.
	signers := map[string]bool{}
	check := func(name string, fn body) (signed, fencedBefore bool) {
		ast.Inspect(fn.block, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || signed {
				return !signed
			}
			if signing(call) || signers[callee(call)] {
				signed = true
				return false
			}
			if fenced[callee(call)] {
				fencedBefore = true
			}
			return true
		})
		return
	}
	var missing []string
	for changed := true; changed; {
		changed = false
		missing = missing[:0]
		for name, fn := range funcs {
			signed, fencedBefore := check(name, fn)
			if !signed || signers[name] {
				continue
			}
			if _, ok := rebootFenceExempt[name]; ok || fencedBefore {
				continue
			}
			if !ast.IsExported(name) && !signers[name] {
				signers[name], changed = true, true
				continue
			}
			missing = append(missing, fn.file+":"+name)
		}
	}
	// Re-check helpers: each must now have only fenced callers.
	for helper := range signers {
		for name, fn := range funcs {
			if name == helper || signers[name] {
				continue
			}
			calls := false
			ast.Inspect(fn.block, func(n ast.Node) bool {
				if call, ok := n.(*ast.CallExpr); ok && callee(call) == helper {
					calls = true
				}
				return true
			})
			if !calls {
				continue
			}
			if _, fencedBefore := check(name, fn); !fencedBefore {
				if _, ok := rebootFenceExempt[name]; !ok {
					missing = append(missing, fn.file+":"+name+" (via "+helper+")")
				}
			}
		}
	}
	count := 0
	for name, fn := range funcs {
		if signed, _ := check(name, fn); signed {
			count++
		}
	}
	sort.Strings(missing)
	for _, m := range missing {
		t.Errorf("%s signs a grant without first checking the reboot recovery fence", m)
	}
	if count < 20 {
		t.Fatalf("found only %d grant-signing functions; scanner is stale", count)
	}
}
