package hostruntime

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// pidMaxLimit is PID_MAX_LIMIT on 64-bit Linux (include/linux/threads.h:
// 4 * 1024 * 1024). kernel.pid_max can never be set above it, so the kernel
// never assigns a larger PID in any PID namespace and /proc/<pid> for such a
// PID cannot exist.
const pidMaxLimit = 4194304

// Fixtures record PIDs of processes the code under test must find gone: the
// exited runtime, the historical helper, the launched Firecracker process.
// Executors prove such a process absent by reading /proc/<pid>
// (ownershipProcess) and refuse with ErrRecoveryRequired while anything holds
// the PID. A small fixture PID such as 100 is often taken in a fresh
// container PID namespace, by a toolchain process or by one of the test
// binary's own threads, and the fixture then fails intermittently. Every
// integer literal used as a PID in this package's tests must therefore be 0
// (an absent identity) or above pidMaxLimit, unless it is classified below as
// a value that is never looked up in /proc.
var fixturePIDLiteralExceptions = map[string]string{
	"persistent_ownership_linux_test.go:TestOwnershipProcessStatIdentity:123":            "parses a synthetic /proc/<pid>/stat line; no process is looked up",
	"resource_envelope_test.go:TestResourceEnvelopeFreshBracketAndRestartStableHash:123": "synthetic observation of the live node process, returned by an injected reader",
	"resource_envelope_test.go:TestResourceEnvelopeFreshBracketAndRestartStableHash:124": "synthetic observation of the restarted live node process, returned by an injected reader",
}

// fixturePIDLiteral is one integer literal the guard reads as a PID.
type fixturePIDLiteral struct {
	file, function string
	line           int
	value          int64
}

func (l fixturePIDLiteral) key() string {
	return fmt.Sprintf("%s:%s:%d", l.file, l.function, l.value)
}

// pidName reports whether an identifier or field name denotes a PID: PID,
// MainPID, launchPID, inventoryFixtureSourcePID, pid, but not PidsMax.
func pidName(name string) bool {
	return strings.HasSuffix(strings.ToLower(name), "pid")
}

func exprName(e ast.Expr) string {
	switch v := e.(type) {
	case *ast.Ident:
		return v.Name
	case *ast.SelectorExpr:
		return v.Sel.Name
	case *ast.StarExpr:
		return exprName(v.X)
	}
	return ""
}

func intLiteral(e ast.Expr) (int64, bool) {
	lit, ok := e.(*ast.BasicLit)
	if !ok || lit.Kind != token.INT {
		return 0, false
	}
	v, err := strconv.ParseInt(lit.Value, 0, 64)
	return v, err == nil
}

// processIdentityTypes are the identity structs whose first field is the PID.
var processIdentityTypes = map[string]bool{"ProcessIdentity": true, "RuntimeIdentity": true, "resourceProcessIdentity": true}

// fixturePIDLiterals returns every integer literal in the package's test
// files that is assigned to a PID.
func fixturePIDLiterals(t *testing.T) []fixturePIDLiteral {
	t.Helper()
	files, err := filepath.Glob("*_test.go")
	if err != nil || len(files) == 0 {
		t.Fatal("no test files", err)
	}
	var out []fixturePIDLiteral
	for _, name := range files {
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, pidLiteralsInFile(fset, name, f)...)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].file != out[j].file {
			return out[i].file < out[j].file
		}
		return out[i].line < out[j].line
	})
	return out
}

// pidLiteralsInFile returns the integer literals of one file that are assigned
// to a PID: a keyed field, an assignment or a declaration whose name ends in
// "pid" (case-insensitive), or the first positional element of a process
// identity literal.
func pidLiteralsInFile(fset *token.FileSet, name string, f *ast.File) []fixturePIDLiteral {
	var out []fixturePIDLiteral
	for _, decl := range f.Decls {
		function := "<package>"
		if fn, ok := decl.(*ast.FuncDecl); ok {
			function = fn.Name.Name
		}
		add := func(e ast.Expr) {
			if v, ok := intLiteral(e); ok {
				out = append(out, fixturePIDLiteral{name, function, fset.Position(e.Pos()).Line, v})
			}
		}
		ast.Inspect(decl, func(n ast.Node) bool {
			switch v := n.(type) {
			case *ast.KeyValueExpr:
				if pidName(exprName(v.Key)) {
					add(v.Value)
				}
			case *ast.CompositeLit:
				if processIdentityTypes[exprName(v.Type)] && len(v.Elts) > 0 {
					if _, keyed := v.Elts[0].(*ast.KeyValueExpr); !keyed {
						add(v.Elts[0])
					}
				}
			case *ast.AssignStmt:
				if len(v.Lhs) == len(v.Rhs) {
					for i, lhs := range v.Lhs {
						if pidName(exprName(lhs)) {
							add(v.Rhs[i])
						}
					}
				}
			case *ast.ValueSpec:
				if len(v.Names) == len(v.Values) {
					for i, id := range v.Names {
						if pidName(id.Name) {
							add(v.Values[i])
						}
					}
				}
			}
			return true
		})
	}
	return out
}

// TestFixturePIDsCannotBeLive is the regression guard for the fake-PID flake
// (#519 review): no fixture may record a PID that a live process could hold.
func TestFixturePIDsCannotBeLive(t *testing.T) {
	literals := fixturePIDLiterals(t)
	used := map[string]bool{}
	large := 0
	for _, l := range literals {
		if l.value == 0 {
			continue
		}
		if l.value > pidMaxLimit {
			large++
			if l.value > 1<<31-1 {
				t.Errorf("%s:%d: fixture PID %d does not fit a Linux pid_t", l.file, l.line, l.value)
			}
			continue
		}
		if _, ok := fixturePIDLiteralExceptions[l.key()]; ok {
			used[l.key()] = true
			continue
		}
		t.Errorf("%s:%d (%s): fixture PID %d can be held by a live process; use a value above PID_MAX_LIMIT (%d), for example %d", l.file, l.line, l.function, l.value, pidMaxLimit, 2000000000+l.value)
	}
	for key := range fixturePIDLiteralExceptions {
		if !used[key] {
			t.Errorf("stale fixture PID exception %s", key)
		}
	}
	// The scan must keep seeing the fixtures it was written for.
	if large < 20 {
		t.Fatalf("guard found only %d fixture PIDs above PID_MAX_LIMIT; the scan no longer reaches the fixtures", large)
	}
}

// TestFixturePIDGuardScan pins the shapes the guard reads, so a refactor of
// the scan cannot silently stop reporting small PIDs.
func TestFixturePIDGuardScan(t *testing.T) {
	src := `package p
var sourcePID = 101
func f() {
	a := ProcessIdentity{100, 1}
	b := ProcessIdentity{PID: 123, StartTicks: 1}
	c := checkpoint.RuntimeIdentity{PID: 234}
	c.PID = 300
	launchPID := 999994
	d := Limits{PidsMax: 64}
	e := ProcessIdentity{self, 1}
	g := ProcessIdentity{StartTicks: 7}
}`
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "x_test.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	var got []int64
	for _, l := range pidLiteralsInFile(fset, "x_test.go", f) {
		got = append(got, l.value)
	}
	want := []int64{101, 100, 123, 234, 300, 999994}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("scan found %v, want %v", got, want)
	}
}
