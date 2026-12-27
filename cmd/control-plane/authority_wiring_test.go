package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strings"
	"testing"
)

// run() has no unit test: it needs PostgreSQL, TLS files and a listener. This
// source guard pins the OPS-05 K0 wiring instead, so dropping or detaching the
// startup report fails a test: run() must call reportAuthority exactly once,
// at the top level of its body (not under a condition), after the metrics are
// built, with the metrics value, the authority state built from the loaded
// issuer, its CA file bytes and the execution key ID, and the wall clock.
func TestRunWiresAuthorityReport(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "main.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var run *ast.FuncDecl
	for _, decl := range file.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv == nil && fn.Name.Name == "run" {
			run = fn
		}
	}
	if run == nil {
		t.Fatal("run() not found in main.go")
	}
	// sources maps each local name to the rendered right-hand sides assigned
	// to it anywhere in run(), and assigned records the first position.
	sources := map[string][]string{}
	assigned := map[string]token.Pos{}
	record := func(lhs []ast.Expr, rhs []ast.Expr) {
		for i, l := range lhs {
			id, ok := l.(*ast.Ident)
			if !ok {
				continue
			}
			var r ast.Expr
			switch {
			case len(rhs) == len(lhs):
				r = rhs[i]
			case len(rhs) == 1:
				r = rhs[0] // v, err := f(): every name comes from f
			default:
				continue
			}
			sources[id.Name] = append(sources[id.Name], render(r))
			if _, seen := assigned[id.Name]; !seen {
				assigned[id.Name] = id.Pos()
			}
		}
	}
	var calls, rotationSetters []*ast.CallExpr
	ast.Inspect(run.Body, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.AssignStmt:
			record(n.Lhs, n.Rhs)
		case *ast.IfStmt:
			if a, ok := n.Init.(*ast.AssignStmt); ok {
				record(a.Lhs, a.Rhs)
			}
		case *ast.CallExpr:
			if render(n.Fun) == "nodeStore.SetAuthorityRotationDue" {
				rotationSetters = append(rotationSetters, n)
			}
			if id, ok := n.Fun.(*ast.Ident); ok && id.Name == "reportAuthority" {
				calls = append(calls, n)
			}
		}
		return true
	})
	if len(calls) != 1 {
		t.Fatalf("run() calls reportAuthority %d times, want exactly once", len(calls))
	}
	call := calls[0]
	topLevel := false
	for _, stmt := range run.Body.List {
		if es, ok := stmt.(*ast.ExprStmt); ok && es.X == ast.Expr(call) {
			topLevel = true
		}
	}
	if !topLevel {
		t.Fatal("reportAuthority is not a top-level statement of run(): it must run whether or not metrics are enabled")
	}
	if len(call.Args) != 4 {
		t.Fatalf("reportAuthority has %d arguments", len(call.Args))
	}
	if got := render(call.Args[0]); got != "os.Stderr" {
		t.Fatalf("startup warnings go to %s, want os.Stderr", got)
	}
	if got := render(call.Args[3]); got != "time.Now()" {
		t.Fatalf("startup report clock is %s, want time.Now()", got)
	}
	from := func(name, want string) bool {
		for _, s := range sources[name] {
			if s == want || strings.HasPrefix(s, want+"(") {
				return true
			}
		}
		return false
	}
	ident := func(e ast.Expr, what string) string {
		id, ok := e.(*ast.Ident)
		if !ok {
			t.Fatalf("%s argument is %s, want a local variable", what, render(e))
		}
		return id.Name
	}
	metricsName := ident(call.Args[1], "metrics")
	if !from(metricsName, "newControlPlaneMetrics") {
		t.Fatalf("metrics argument %s is not assigned from newControlPlaneMetrics()", metricsName)
	}
	if call.Pos() < assigned[metricsName] {
		t.Fatal("reportAuthority runs before the metrics are built")
	}
	stateName := ident(call.Args[2], "authority")
	var build *ast.CallExpr
	ast.Inspect(run.Body, func(n ast.Node) bool {
		if a, ok := n.(*ast.AssignStmt); ok && len(a.Lhs) == 1 && len(a.Rhs) == 1 {
			if id, ok := a.Lhs[0].(*ast.Ident); ok && id.Name == stateName {
				if c, ok := a.Rhs[0].(*ast.CallExpr); ok && render(c.Fun) == "newAuthorityState" {
					build = c
				}
			}
		}
		return true
	})
	if build == nil || len(build.Args) != 4 {
		t.Fatalf("authority argument %s is not assigned from newAuthorityState(issuer, caPEM, keyID, restored)", stateName)
	}
	if ident(build.Args[3], "restore receipt") != "restored" || !from("retiredExecutionKeys", "restoredAuthority") || assigned["retiredExecutionKeys"] >= build.Pos() {
		t.Fatal("takeover warning must follow restore validation")
	}
	if len(rotationSetters) != 1 || render(rotationSetters[0]) != "nodeStore.SetAuthorityRotationDue("+stateName+".rotationDue)" || rotationSetters[0].Pos() <= build.End() || rotationSetters[0].Pos() >= assigned["handler"] {
		t.Fatal("administrator status must receive the validated startup warning before handler creation")
	}
	issuerName := ident(build.Args[0], "issuer")
	ok := from(issuerName, "nodepki.LoadIssuer")
	for _, s := range sources[issuerName] {
		if from(s, "nodepki.LoadIssuer") {
			ok = true
		}
	}
	if !ok {
		t.Fatalf("issuer %s is not the issuer loaded by nodepki.LoadIssuer", issuerName)
	}
	caName := ident(build.Args[1], "CA PEM")
	ok = false
	for _, s := range sources[caName] {
		if from(s, "os.ReadFile") && strings.Contains(strings.Join(sources[s], " "), "cfg.NodeCACertFile") {
			ok = true
		}
	}
	if !ok {
		t.Fatalf("CA PEM %s is not the bytes read from cfg.NodeCACertFile (the file nodes pin)", caName)
	}
	keyName := ident(build.Args[2], "execution key ID")
	if !from(keyName, "executionSigner.KeyID") {
		t.Fatalf("execution key ID %s is not executionSigner.KeyID()", keyName)
	}
}

func render(e ast.Expr) string {
	switch e := e.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.SelectorExpr:
		return render(e.X) + "." + e.Sel.Name
	case *ast.CallExpr:
		args := make([]string, len(e.Args))
		for i, a := range e.Args {
			args[i] = render(a)
		}
		return render(e.Fun) + "(" + strings.Join(args, ", ") + ")"
	case *ast.BasicLit:
		return e.Value
	}
	return "?"
}
