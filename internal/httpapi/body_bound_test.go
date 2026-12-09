package httpapi

import (
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// M7-03 request-body exhaustion guard. Every handler function in the control
// plane and the preview gateway that touches an *http.Request body must first
// wrap it in http.MaxBytesReader with a constant limit no larger than
// maxRequestBodyBound. This is a source-level guard so that a new route cannot
// read an unbounded body (io.ReadAll, json.NewDecoder(r.Body), io.Copy) without
// failing local validation. The integration test
// TestOversizedBodiesNeverReadPastBound proves the limits at runtime.
const maxRequestBodyBound = 8 << 20

// rebootRegistrationBodyBound is the one exception to maxRequestBodyBound
// (CKP-19): the administrator reboot registration carries two 8 MiB contract
// artifacts plus their envelope, and its handler reads it only after the
// platform administrator check. Only decodeRebootRegistration may use it.
const rebootRegistrationBodyBound = 2*hostruntime.MaxRebootContractBytes + hostruntime.MaxRebootEnvelopeBytes

func TestEveryRequestBodyReadIsBounded(t *testing.T) {
	type use struct {
		file, fn string
		limit    int64
	}
	var bounded []use
	registrationExceptions := 0
	for _, dir := range []string{".", filepath.Join("..", "previewgateway")} {
		fset := token.NewFileSet()
		entries, e := os.ReadDir(dir)
		if e != nil {
			t.Fatal(e)
		}
		var files []*ast.File
		for _, entry := range entries {
			name := entry.Name()
			if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			f, e := parser.ParseFile(fset, filepath.Join(dir, name), nil, 0)
			if e != nil {
				t.Fatal(e)
			}
			files = append(files, f)
		}
		consts := map[string]ast.Expr{}
		for _, f := range files {
			for _, decl := range f.Decls {
				if g, ok := decl.(*ast.GenDecl); ok && g.Tok == token.CONST {
					for _, spec := range g.Specs {
						v := spec.(*ast.ValueSpec)
						for i, n := range v.Names {
							if i < len(v.Values) {
								consts[n.Name] = v.Values[i]
							}
						}
					}
				}
			}
		}
		var eval func(ast.Expr) (int64, bool)
		eval = func(x ast.Expr) (int64, bool) {
			switch v := x.(type) {
			case *ast.BasicLit:
				n, e := strconv.ParseInt(v.Value, 0, 64)
				return n, e == nil
			case *ast.ParenExpr:
				return eval(v.X)
			case *ast.Ident:
				if c, ok := consts[v.Name]; ok {
					return eval(c)
				}
			case *ast.BinaryExpr:
				a, ok1 := eval(v.X)
				b, ok2 := eval(v.Y)
				if !ok1 || !ok2 {
					return 0, false
				}
				switch v.Op {
				case token.SHL:
					return a << b, true
				case token.MUL:
					return a * b, true
				case token.ADD:
					return a + b, true
				}
			}
			return 0, false
		}
		for _, f := range files {
			for _, decl := range f.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Body == nil {
					continue
				}
				where := fset.Position(fn.Pos()).Filename + ":" + fn.Name.Name
				requests := map[string]bool{}
				for _, field := range fn.Type.Params.List {
					if star, ok := field.Type.(*ast.StarExpr); ok {
						if sel, ok := star.X.(*ast.SelectorExpr); ok && sel.Sel.Name == "Request" {
							if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Name == "http" {
								for _, n := range field.Names {
									requests[n.Name] = true
								}
							}
						}
					}
				}
				// Find the first MaxBytesReader wrap of each request body.
				wrapped := map[string]token.Pos{}
				wrapCall := map[*ast.SelectorExpr]bool{}
				ast.Inspect(fn.Body, func(n ast.Node) bool {
					call, ok := n.(*ast.CallExpr)
					if !ok {
						return true
					}
					sel, ok := call.Fun.(*ast.SelectorExpr)
					if !ok || sel.Sel.Name != "MaxBytesReader" || len(call.Args) != 3 {
						return true
					}
					if pkg, ok := sel.X.(*ast.Ident); !ok || pkg.Name != "http" {
						return true
					}
					body, ok := call.Args[1].(*ast.SelectorExpr)
					if !ok || body.Sel.Name != "Body" {
						return true
					}
					req, ok := body.X.(*ast.Ident)
					if !ok || !requests[req.Name] {
						return true
					}
					limit, ok := eval(call.Args[2])
					exception := filepath.Base(fset.Position(fn.Pos()).Filename) == "reboot_retirement.go" && fn.Name.Name == "decodeRebootRegistration" && limit == rebootRegistrationBodyBound
					if exception {
						registrationExceptions++
					}
					if !ok || limit <= 0 || (limit > maxRequestBodyBound && !exception) {
						t.Errorf("%s: MaxBytesReader limit is not a constant within %d bytes", where, maxRequestBodyBound)
					}
					if _, seen := wrapped[req.Name]; !seen {
						wrapped[req.Name] = call.Pos()
						bounded = append(bounded, use{filepath.Base(fset.Position(fn.Pos()).Filename), fn.Name.Name, limit})
					}
					wrapCall[body] = true
					return true
				})
				// Every other read of the body must come after the wrap. An
				// assignment target (r.Body = ...) and Close are not reads.
				ast.Inspect(fn.Body, func(n ast.Node) bool {
					if assign, ok := n.(*ast.AssignStmt); ok {
						for _, lhs := range assign.Lhs {
							if sel, ok := lhs.(*ast.SelectorExpr); ok && sel.Sel.Name == "Body" {
								wrapCall[sel] = true
							}
						}
					}
					if call, ok := n.(*ast.CallExpr); ok {
						if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Close" {
							if body, ok := sel.X.(*ast.SelectorExpr); ok && body.Sel.Name == "Body" {
								wrapCall[body] = true
							}
						}
					}
					sel, ok := n.(*ast.SelectorExpr)
					if !ok || sel.Sel.Name != "Body" || wrapCall[sel] {
						return true
					}
					req, ok := sel.X.(*ast.Ident)
					if !ok || !requests[req.Name] {
						return true
					}
					pos, ok := wrapped[req.Name]
					if !ok || sel.Pos() < pos {
						t.Errorf("%s: %s.Body is read without a preceding http.MaxBytesReader (%s)", where, req.Name, fset.Position(sel.Pos()))
					}
					return true
				})
				// Readers that slurp whole streams are never used on request data.
				ast.Inspect(fn.Body, func(n ast.Node) bool {
					call, ok := n.(*ast.CallExpr)
					if !ok {
						return true
					}
					if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "ReadAll" {
						if pkg, ok := sel.X.(*ast.Ident); ok && (pkg.Name == "io" || pkg.Name == "ioutil") {
							t.Errorf("%s: io.ReadAll in a request path (%s)", where, fset.Position(call.Pos()))
						}
					}
					return true
				})
			}
		}
	}
	if registrationExceptions != 1 {
		t.Fatalf("the reboot registration body bound exception is used %d times, want exactly once in decodeRebootRegistration", registrationExceptions)
	}
	sort.Slice(bounded, func(i, j int) bool { return bounded[i].file+bounded[i].fn < bounded[j].file+bounded[j].fn })
	if len(bounded) < 5 {
		t.Fatalf("guard found only %d bounded body readers; the parser no longer sees the handlers", len(bounded))
	}
	for _, u := range bounded {
		t.Logf("bounded body: %s %s limit=%d", u.file, u.fn, u.limit)
	}
}

// CKP-19: the 16 MiB registration bound is exempt from the 8 MiB guard only
// because its single reader runs after the platform administrator check.
// Calling decodeRebootRegistration from any other place, or before that
// check, would let a session that is not an administrator make the control
// plane buffer the large body, so the guard pins its only call site: inside
// rebootRequest, after an `if !platformAdmin { ... return ... }` statement
// that precedes it in the same block.
func TestRebootRegistrationReaderIsAdminGated(t *testing.T) {
	fset := token.NewFileSet()
	entries, e := os.ReadDir(".")
	if e != nil {
		t.Fatal(e)
	}
	var calls []string
	rebootCallers := 0
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, e := parser.ParseFile(fset, name, nil, 0)
		if e != nil {
			t.Fatal(e)
		}
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			// Any reference, not only a call: a function value alias counts.
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				id, ok := n.(*ast.Ident)
				if ok && id.Name == "decodeRebootRegistration" {
					calls = append(calls, name+":"+fn.Name.Name)
					if fn.Name.Name != "rebootRequest" || name != "reboot_retirement.go" {
						t.Errorf("decodeRebootRegistration referenced from %s:%s (%s); only rebootRequest may read the registration", name, fn.Name.Name, fset.Position(id.Pos()))
					}
				}
				return true
			})
			// The gate's input is the authenticated session's own flag: every
			// caller passes principal.User.PlatformAdmin.
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "rebootRequest" {
					rebootCallers++
					if len(call.Args) != 4 || types.ExprString(call.Args[3]) != "principal.User.PlatformAdmin" {
						t.Errorf("%s: rebootRequest's platformAdmin argument is not principal.User.PlatformAdmin", fset.Position(call.Pos()))
					}
				}
				return true
			})
			if fn.Name.Name != "rebootRequest" || name != "reboot_retirement.go" {
				continue
			}
			gated := false
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				block, ok := n.(*ast.BlockStmt)
				if !ok {
					return true
				}
				seenGate := false
				for _, stmt := range block.List {
					if isPlatformAdminGate(stmt) {
						seenGate = true
					}
					found := false
					ast.Inspect(stmt, func(m ast.Node) bool {
						if id, ok := m.(*ast.Ident); ok && id.Name == "decodeRebootRegistration" {
							found = true
						}
						return !found
					})
					if found && seenGate && !isPlatformAdminGate(stmt) {
						if _, nested := stmt.(*ast.BlockStmt); !nested {
							gated = true
						}
					}
				}
				return true
			})
			if !gated {
				t.Error("rebootRequest reads the registration without a preceding `if !platformAdmin { return }` in the same block")
			}
		}
	}
	if len(calls) != 1 {
		t.Fatalf("decodeRebootRegistration referenced %d times (%v), want exactly once in rebootRequest", len(calls), calls)
	}
	if rebootCallers == 0 {
		t.Fatal("no rebootRequest caller found; the guard no longer sees the router")
	}
}

// isPlatformAdminGate matches `if !platformAdmin { ...; return ... }`.
func isPlatformAdminGate(stmt ast.Stmt) bool {
	s, ok := stmt.(*ast.IfStmt)
	if !ok || s.Init != nil || s.Else != nil {
		return false
	}
	not, ok := s.Cond.(*ast.UnaryExpr)
	if !ok || not.Op != token.NOT {
		return false
	}
	if id, ok := not.X.(*ast.Ident); !ok || id.Name != "platformAdmin" {
		return false
	}
	if len(s.Body.List) == 0 {
		return false
	}
	_, ret := s.Body.List[len(s.Body.List)-1].(*ast.ReturnStmt)
	return ret
}
