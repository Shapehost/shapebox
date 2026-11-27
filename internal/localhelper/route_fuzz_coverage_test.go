package localhelper

import (
	"go/ast"
	"go/constant"
	"go/parser"
	"go/token"
	"os"
	"sort"
	"strings"
	"testing"
)

// helperRoutesNotFuzzed are the helper routes the handlers dispatch on that
// FuzzHelperRoutes does not drive, each with the reason. Any other route the
// handler source dispatches on must be in helperRoutes().
var helperRoutesNotFuzzed = map[string]string{
	rebootPreparePath:                  "reboot family: needs a real RebootRecoveryPolicy; graph is FuzzDecodeRecoveryGraph's",
	rebootCommitPath:                   "reboot family: needs a real RebootRecoveryPolicy; graph is FuzzDecodeRecoveryGraph's",
	rebootRetirementPath:               "reboot family: needs a real preparation manager",
	rebootCollectionPath:               "reboot family: needs a real preparation manager",
	publicationRestorePrefix + "write": "binary write framing: FuzzPublicationRestoreWrite",
	generationMetricsPath:              "GET without a body",
	ProcessMetricsPath:                 "GET without a body (OPS-10)",
	"/v1/linux-smoke/generation":       "GET without a body",
	"/v1/probe":                        "GET without a body",
}

// TestHelperRouteTableCoversHandlers derives the route set from the handler
// source itself: every path the package compares a request's URL.Path with
// (==, !=, switch cases, and the cases of a switch on
// strings.TrimPrefix(r.URL.Path, prefix)). A route added to a handler and not
// to helperRoutes() or helperRoutesNotFuzzed fails here, so the fuzz table can
// not silently skip it.
func TestHelperRouteTableCoversHandlers(t *testing.T) {
	fset := token.NewFileSet()
	entries, e := os.ReadDir(".")
	if e != nil {
		t.Fatal(e)
	}
	var files []*ast.File
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, e := parser.ParseFile(fset, name, nil, 0)
		if e != nil {
			t.Fatal(e)
		}
		files = append(files, f)
	}
	consts := map[string]constant.Value{}
	var eval func(ast.Expr) (string, bool)
	eval = func(x ast.Expr) (string, bool) {
		switch x := x.(type) {
		case *ast.BasicLit:
			if x.Kind != token.STRING {
				return "", false
			}
			v := constant.MakeFromLiteral(x.Value, x.Kind, 0)
			return constant.StringVal(v), true
		case *ast.Ident:
			if v, ok := consts[x.Name]; ok && v.Kind() == constant.String {
				return constant.StringVal(v), true
			}
		case *ast.ParenExpr:
			return eval(x.X)
		case *ast.BinaryExpr:
			if x.Op == token.ADD {
				a, ok1 := eval(x.X)
				b, ok2 := eval(x.Y)
				return a + b, ok1 && ok2
			}
		}
		return "", false
	}
	for _, f := range files {
		for _, d := range f.Decls {
			g, ok := d.(*ast.GenDecl)
			if !ok || g.Tok != token.CONST {
				continue
			}
			for _, s := range g.Specs {
				vs := s.(*ast.ValueSpec)
				for i, n := range vs.Names {
					if i < len(vs.Values) {
						if v, ok := eval(vs.Values[i]); ok {
							consts[n.Name] = constant.MakeString(v)
						}
					}
				}
			}
		}
	}
	isPath := func(x ast.Expr) bool {
		s, ok := x.(*ast.SelectorExpr)
		if !ok || s.Sel.Name != "Path" {
			return false
		}
		u, ok := s.X.(*ast.SelectorExpr)
		return ok && u.Sel.Name == "URL"
	}
	found := map[string]bool{}
	addPath := func(x ast.Expr, prefix string) {
		if v, ok := eval(x); ok && strings.HasPrefix(prefix+v, "/v1/") {
			found[prefix+v] = true
		}
	}
	for _, f := range files {
		ast.Inspect(f, func(n ast.Node) bool {
			fn, ok := n.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				return true
			}
			// Identifiers holding strings.TrimPrefix(r.URL.Path, prefix).
			trimmed := map[string]string{}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				a, ok := n.(*ast.AssignStmt)
				if !ok || len(a.Lhs) != 1 || len(a.Rhs) != 1 {
					return true
				}
				call, ok := a.Rhs[0].(*ast.CallExpr)
				if !ok || len(call.Args) != 2 || !isPath(call.Args[0]) {
					return true
				}
				if sel, ok := call.Fun.(*ast.SelectorExpr); !ok || sel.Sel.Name != "TrimPrefix" {
					return true
				}
				id, ok := a.Lhs[0].(*ast.Ident)
				p, okp := eval(call.Args[1])
				if ok && okp {
					trimmed[id.Name] = p
				}
				return true
			})
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.BinaryExpr:
					if n.Op != token.EQL && n.Op != token.NEQ {
						return true
					}
					for _, pair := range [][2]ast.Expr{{n.X, n.Y}, {n.Y, n.X}} {
						if isPath(pair[0]) {
							addPath(pair[1], "")
						}
						if id, ok := pair[0].(*ast.Ident); ok {
							if p, ok := trimmed[id.Name]; ok {
								addPath(pair[1], p)
							}
						}
					}
				case *ast.SwitchStmt:
					prefix, ok := "", isPath(n.Tag)
					if id, isID := n.Tag.(*ast.Ident); isID {
						prefix, ok = trimmed[id.Name]
					}
					if !ok {
						return true
					}
					for _, c := range n.Body.List {
						for _, x := range c.(*ast.CaseClause).List {
							addPath(x, prefix)
						}
					}
				}
				return true
			})
			return false
		})
	}
	listed := map[string]bool{}
	for _, rt := range helperRoutes() {
		listed[rt.path] = true
		if !found[rt.path] {
			t.Errorf("%s is in helperRoutes() but no handler dispatches on it", rt.path)
		}
	}
	for p := range helperRoutesNotFuzzed {
		if !found[p] {
			t.Errorf("%s is in helperRoutesNotFuzzed but no handler dispatches on it", p)
		}
		if listed[p] {
			t.Errorf("%s is both fuzzed and excluded", p)
		}
	}
	var missing []string
	for p := range found {
		if !listed[p] && helperRoutesNotFuzzed[p] == "" {
			missing = append(missing, p)
		}
	}
	sort.Strings(missing)
	for _, p := range missing {
		t.Errorf("handler route %s is neither fuzzed (helperRoutes) nor excluded (helperRoutesNotFuzzed)", p)
	}
	if len(found) < len(listed) || len(listed) < 90 {
		t.Fatalf("derived %d handler routes, %d fuzzed", len(found), len(listed))
	}
	t.Logf("derived %d handler routes from source: %d fuzzed, %d excluded", len(found), len(listed), len(helperRoutesNotFuzzed))
}
