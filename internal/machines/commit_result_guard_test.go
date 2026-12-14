package machines

import (
	"fmt"
	"go/ast"
	"go/token"
	"testing"
)

// A direct multi-value return cannot inspect the commit error before
// publishing the other results. Allow only explicit zero values there.
// Separate assignments and helper bodies still need transaction tests.
func provisionalCommitReturns(files []guardSource) []string {
	var failures []string
	for _, src := range files {
		for _, decl := range src.file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				ret, ok := n.(*ast.ReturnStmt)
				if !ok || len(ret.Results) < 2 {
					return true
				}
				last := len(ret.Results) - 1
				call, ok := ast.Unparen(ret.Results[last]).(*ast.CallExpr)
				if !ok || (guardCallee(call) != "Commit" && guardCallee(call) != "RecordAndCommit") {
					return true
				}
				for _, result := range ret.Results[:last] {
					switch v := ast.Unparen(result).(type) {
					case *ast.Ident:
						if v.Name == "nil" || v.Name == "false" {
							continue
						}
					case *ast.BasicLit:
						if v.Kind == token.INT && v.Value == "0" || v.Kind == token.STRING && v.Value == `""` {
							continue
						}
					}
					failures = append(failures, fmt.Sprintf("%s: %s returns a provisional result alongside %s", src.name, fn.Name, guardCallee(call)))
					break
				}
				return false
			})
		}
	}
	return failures
}

func TestCommitResultGuard(t *testing.T) {
	for _, failure := range provisionalCommitReturns(parseGuardSources(t, readGuardSources(t))) {
		t.Error(failure)
	}
}

func TestCommitResultGuardExamples(t *testing.T) {
	for _, tt := range []struct {
		expr string
		want int
	}{
		{"out, tx.Commit()", 1},
		{"nil, true, (check.Commit())", 1},
		{"grant, false, audit.RecordAndCommit(ctx, tx, event)", 1},
		{"nil, nil, tx.Commit()", 0},
		{"false, tx.Commit()", 0},
		{"0, tx.Commit()", 0},
		{"confirmedResult(out, tx.Commit())", 0},
		{"tx.Commit()", 0},
	} {
		files := parseGuardSources(t, map[string]string{"example.go": "package machines\nfunc example(){return " + tt.expr + "}"})
		if got := provisionalCommitReturns(files); len(got) != tt.want {
			t.Errorf("%s: got %v, want %d violations", tt.expr, got, tt.want)
		}
	}
}
