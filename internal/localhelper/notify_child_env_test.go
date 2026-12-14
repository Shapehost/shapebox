package localhelper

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
)

// helperExecPackages are the packages linked into the helper whose children
// must get an explicit environment. Include the guest Android packages
// and cprecovery, reached through machines' restore receipt checks. The
// helper itself does not run PostgreSQL tools or offsite backup hooks.
var helperExecPackages = []string{"localhelper", "hostruntime", "installer", "androidruntime", "androidtext", "cprecovery"}

// guestOnlyExecPackages are linked into the helper but start processes only
// inside the guest agent and its desktop supervisor, some of them (the guest
// shell and exec jobs) with an environment built elsewhere.
var guestOnlyExecPackages = []string{"guestprotocol", "guestdesktopbridge"}

// BRW-11 guard: every child the helper process starts gets an explicit
// environment, so nothing it inherits (NOTIFY_SOCKET, the service's
// credentials directory, ...) reaches it even if the process environment is
// not scrubbed.
func TestHelperChildProcessesSetExplicitEnvironment(t *testing.T) {
	sites := 0
	for _, pkg := range helperExecPackages {
		for _, file := range parsePackageFiles(t, pkg) {
			for _, problem := range childEnvironmentProblems(file.fset, file.ast, &sites) {
				t.Error(problem)
			}
		}
	}
	// The scan must see the known exec sites (jailer, ip, nft, systemctl,
	// version probes, docker, adb); zero means it no longer finds them.
	if sites < 8 {
		t.Fatalf("found %d exec sites, want at least 8", sites)
	}
}

// Every package the helper links that can start a process is either scanned
// above or known to run only in the guest. A new host-side package with an
// exec site must join helperExecPackages.
func TestHelperExecPackagesCoverLinkedPackages(t *testing.T) {
	module := moduleInternalPrefix(t)
	known := map[string]bool{}
	for _, pkg := range append(append([]string{}, helperExecPackages...), guestOnlyExecPackages...) {
		known[pkg] = true
	}
	seen := map[string]bool{}
	queue := []string{"localhelper"}
	var unknown []string
	for len(queue) > 0 {
		pkg := queue[0]
		queue = queue[1:]
		if seen[pkg] {
			continue
		}
		seen[pkg] = true
		starts := 0
		for _, file := range parsePackageFiles(t, pkg) {
			for _, spec := range file.ast.Imports {
				path, _ := strconv.Unquote(spec.Path.Value)
				if strings.HasPrefix(path, module) {
					queue = append(queue, strings.TrimPrefix(path, module))
				}
			}
			sites := 0
			problems := childEnvironmentProblems(file.fset, file.ast, &sites)
			starts += sites + len(problems)
		}
		if starts > 0 && !known[pkg] {
			unknown = append(unknown, pkg)
		}
	}
	sort.Strings(unknown)
	for _, pkg := range unknown {
		t.Errorf("helper links internal/%s, which starts processes; add it to helperExecPackages (or guestOnlyExecPackages if it runs only in the guest)", pkg)
	}
	for pkg := range known {
		if !seen[pkg] {
			t.Errorf("internal/%s is listed but no longer linked by the helper", pkg)
		}
	}
}

type parsedFile struct {
	fset *token.FileSet
	ast  *ast.File
}

// parsePackageFiles parses every non-test file of internal/<pkg>, whatever
// its build constraints.
func parsePackageFiles(t *testing.T, pkg string) []parsedFile {
	t.Helper()
	files, err := filepath.Glob(filepath.Join("..", filepath.FromSlash(pkg), "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		t.Fatalf("internal/%s has no Go files", pkg)
	}
	var parsed []parsedFile
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		parsed = append(parsed, parsedFile{fset, file})
	}
	return parsed
}

func moduleInternalPrefix(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if fields := strings.Fields(line); len(fields) == 2 && fields[0] == "module" {
			return fields[1] + "/internal/"
		}
	}
	t.Fatal("go.mod names no module")
	return ""
}

// importNames maps the local name of each process-start import in file to its
// path. A dot import is reported, since its calls cannot be recognised.
func importNames(fset *token.FileSet, file *ast.File) (map[string]string, []string) {
	names := map[string]string{}
	var problems []string
	for _, spec := range file.Imports {
		path, _ := strconv.Unquote(spec.Path.Value)
		name := path[strings.LastIndex(path, "/")+1:]
		if spec.Name != nil {
			name = spec.Name.Name
		}
		if path == "os" || path == "os/exec" || path == "syscall" || path == "golang.org/x/sys/unix" {
			if name == "." {
				problems = append(problems, fset.Position(spec.Pos()).String()+": dot import of "+path+" hides process starts from the BRW-11 scan")
				continue
			}
			names[name] = path
		}
	}
	return names, problems
}

func childEnvironmentProblems(fset *token.FileSet, file *ast.File, sites *int) []string {
	names, problems := importNames(fset, file)
	qualified := func(expr ast.Expr) (string, string) {
		selector, ok := expr.(*ast.SelectorExpr)
		if !ok {
			return "", ""
		}
		pkg, ok := selector.X.(*ast.Ident)
		if !ok {
			return "", ""
		}
		return names[pkg.Name], selector.Sel.Name
	}
	var stack []ast.Node
	ast.Inspect(file, func(n ast.Node) bool {
		if n == nil {
			stack = stack[:len(stack)-1]
			return true
		}
		stack = append(stack, n)
		where := fset.Position(n.Pos()).String()
		if literal, ok := n.(*ast.CompositeLit); ok {
			if path, name := qualified(literal.Type); path == "os/exec" && name == "Cmd" {
				problems = append(problems, where+": exec.Cmd literal; use exec.Command with an explicit Env")
			}
			return true
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		path, name := qualified(call.Fun)
		switch {
		case path == "os/exec" && (name == "Command" || name == "CommandContext"):
		case (path == "os" && name == "StartProcess") || ((path == "syscall" || path == "golang.org/x/sys/unix") && (name == "ForkExec" || name == "Exec" || name == "StartProcess")):
			problems = append(problems, where+": raw process start; use exec.Cmd with an explicit Env")
			return true
		default:
			return true
		}
		*sites++
		var target string
		var body *ast.BlockStmt
		for i := len(stack) - 2; i >= 0 && body == nil; i-- {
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
		}
		if target == "" || target == "_" || body == nil {
			problems = append(problems, where+": exec command not assigned to a variable whose Env is set")
			return true
		}
		set := false
		ast.Inspect(body, func(m ast.Node) bool {
			assign, ok := m.(*ast.AssignStmt)
			if !ok {
				return true
			}
			for j, lhs := range assign.Lhs {
				if types.ExprString(lhs) != target+".Env" || j >= len(assign.Rhs) {
					continue
				}
				set = true
				// The inherited environment, whole or extended, is no
				// explicit environment.
				ast.Inspect(assign.Rhs[j], func(r ast.Node) bool {
					if ident, ok := r.(*ast.Ident); ok && ident.Name == "nil" {
						problems = append(problems, fset.Position(r.Pos()).String()+": "+target+".Env = nil inherits the helper environment")
					}
					if inner, ok := r.(*ast.CallExpr); ok {
						if p, f := qualified(inner.Fun); (p == "os" || p == "syscall" || p == "golang.org/x/sys/unix") && f == "Environ" {
							problems = append(problems, fset.Position(r.Pos()).String()+": "+target+".Env copies the helper environment")
						}
					}
					return true
				})
			}
			return true
		})
		if !set {
			problems = append(problems, where+": "+target+".Env is never set; the child would inherit the helper environment")
		}
		return true
	})
	return problems
}
