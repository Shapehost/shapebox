package localhelper

import (
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// BRW-11 guard: every child the helper process starts gets an explicit
// environment, so nothing it inherits (NOTIFY_SOCKET, the service's
// credentials directory, ...) reaches it even if the process environment is
// not scrubbed. The packages are the host-side ones the helper runs that start
// processes; the guest packages it links run only inside the guest.
func TestHelperChildProcessesSetExplicitEnvironment(t *testing.T) {
	dirs := []string{".", "../hostruntime", "../installer"}
	sites := 0
	for _, dir := range dirs {
		files, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range files {
			if strings.HasSuffix(name, "_test.go") {
				continue
			}
			src, err := os.ReadFile(name)
			if err != nil {
				t.Fatal(err)
			}
			fset := token.NewFileSet()
			file, err := parser.ParseFile(fset, name, src, 0)
			if err != nil {
				t.Fatal(err)
			}
			for _, problem := range childEnvironmentProblems(fset, file, &sites) {
				t.Error(problem)
			}
		}
	}
	// The scan must see the known exec sites (jailer, ip, nft, systemctl,
	// version probes); zero means it no longer finds them.
	if sites < 6 {
		t.Fatalf("found %d exec sites, want at least 6", sites)
	}
}

func childEnvironmentProblems(fset *token.FileSet, file *ast.File, sites *int) []string {
	var problems []string
	var stack []ast.Node
	ast.Inspect(file, func(n ast.Node) bool {
		if n == nil {
			stack = stack[:len(stack)-1]
			return true
		}
		stack = append(stack, n)
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		selector, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		pkg, ok := selector.X.(*ast.Ident)
		if !ok {
			return true
		}
		where := fset.Position(call.Pos()).String()
		switch {
		case pkg.Name == "exec" && (selector.Sel.Name == "Command" || selector.Sel.Name == "CommandContext"):
		case (pkg.Name == "os" && selector.Sel.Name == "StartProcess") || ((pkg.Name == "syscall" || pkg.Name == "unix") && (selector.Sel.Name == "ForkExec" || selector.Sel.Name == "Exec" || selector.Sel.Name == "StartProcess")):
			problems = append(problems, where+": raw process start; use exec.Cmd with an explicit Env")
			return true
		default:
			return true
		}
		*sites++
		var target string
		var body *ast.BlockStmt
		for i := len(stack) - 2; i >= 0; i-- {
			switch parent := stack[i].(type) {
			case *ast.AssignStmt:
				if target == "" && i == len(stack)-2 {
					for j, rhs := range parent.Rhs {
						if rhs == call && j < len(parent.Lhs) {
							target = types.ExprString(parent.Lhs[j])
						}
					}
				}
			case *ast.FuncDecl:
				body = parent.Body
			case *ast.FuncLit:
				body = parent.Body
			}
			if body != nil {
				break
			}
		}
		if target == "" || target == "_" || body == nil {
			problems = append(problems, where+": exec command not assigned to a variable whose Env is set")
			return true
		}
		set := false
		ast.Inspect(body, func(m ast.Node) bool {
			if assign, ok := m.(*ast.AssignStmt); ok {
				for _, lhs := range assign.Lhs {
					if types.ExprString(lhs) == target+".Env" {
						set = true
					}
				}
			}
			return !set
		})
		if !set {
			problems = append(problems, where+": "+target+".Env is never set; the child would inherit the helper environment")
		}
		return true
	})
	return problems
}
