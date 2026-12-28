package localhelper

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"sort"
	"strings"
	"testing"
)

// OPS-05 K0: the source side of "the helper reads its runtime trust once"
// (TestHelperRuntimeTrustNotReloadedFromDisk is the behavioural side). The
// trust file is loaded only by the two startup routines, serveConfigured and
// ServeHistoricalRecovery, each once, directly in its body (never in a
// closure, so never per request), and the loaded trust is set only when the
// runtime handler is built. A per-request re-read, a reload path or a field
// that carries the trust file to the handler fails this test. K4 (design
// §3.3) replaces it with an explicit, root-only reload.
func TestHelperRuntimeTrustLoadedOnlyAtStart(t *testing.T) {
	names, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var entries, loads, fileReads, trustWrites []string
	for _, entry := range names {
		name := entry.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			where := name + ":" + fn.Name.Name
			var walk func(n ast.Node, inClosure bool)
			walk = func(n ast.Node, inClosure bool) {
				ast.Inspect(n, func(m ast.Node) bool {
					switch x := m.(type) {
					case *ast.FuncLit:
						if m != n {
							walk(x.Body, true)
							return false
						}
					case *ast.Ident:
						if x.Name == "serveConfigured" {
							// Both public entry points must return the direct call.
							// Reject aliases, closures and additional references.
							list := fn.Body.List
							ret, ok := list[len(list)-1].(*ast.ReturnStmt)
							if inClosure || !ok || len(ret.Results) != 1 {
								t.Fatalf("indirect startup at %s", where)
							}
							call, ok := ret.Results[0].(*ast.CallExpr)
							if !ok || call.Fun != x || len(call.Args) != 3 {
								t.Fatalf("unexpected startup call at %s", where)
							}
							delegated, ok := call.Args[2].(*ast.Ident)
							if !ok {
								t.Fatalf("nonliteral startup mode at %s", where)
							}
							entries = append(entries, where+"="+delegated.Name)
						}
					case *ast.CallExpr:
						if id, ok := x.Fun.(*ast.Ident); ok && id.Name == "loadRuntimeTrust" {
							site := where
							if inClosure {
								site += " (closure)"
							}
							loads = append(loads, site)
						}
					case *ast.SelectorExpr:
						if x.Sel.Name == "RuntimeTrustFile" {
							fileReads = append(fileReads, where)
						}
					case *ast.AssignStmt:
						for _, l := range x.Lhs {
							if s, ok := l.(*ast.SelectorExpr); ok && s.Sel.Name == "trust" {
								trustWrites = append(trustWrites, where)
							}
						}
					case *ast.KeyValueExpr:
						if k, ok := x.Key.(*ast.Ident); ok && k.Name == "trust" {
							trustWrites = append(trustWrites, where+" (literal)")
						}
					}
					return true
				})
			}
			walk(fn.Body, false)
		}
	}
	sort.Strings(entries)
	if strings.Join(entries, ",") != "server.go:Serve=false,server.go:ServeDelegatedFleet=true" {
		t.Fatalf("unexpected configured startup paths %v", entries)
	}
	sort.Strings(loads)
	if strings.Join(loads, ",") != "historical_recovery.go:ServeHistoricalRecovery,server.go:serveConfigured" {
		t.Fatalf("runtime trust is loaded at %v, want once in serveConfigured and once in ServeHistoricalRecovery, never in a closure", loads)
	}
	for _, at := range fileReads {
		switch at {
		case "config.go:bindLiveRecoveryState", "server.go:ServeDelegatedFleet", "server.go:serveConfigured", "historical_recovery.go:ServeHistoricalRecovery":
		default:
			t.Fatalf("runtime_trust_file is read at %s; only validation and the two startup routines may read it", at)
		}
	}
	sort.Strings(trustWrites)
	want := "historical_recovery.go:ServeHistoricalRecovery (literal),server.go:serveConfigured (literal),server.go:serveConfigured (literal)"
	if strings.Join(trustWrites, ",") != want {
		t.Fatalf("runtime handler trust is set at %v, want only where serveConfigured and ServeHistoricalRecovery build the handler", trustWrites)
	}
}
