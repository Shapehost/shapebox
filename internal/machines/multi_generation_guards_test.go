package machines

import (
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// Step 2 of docs/design/multi-generation-reboot-contract.md: two source-scan
// guards over code that exists today. Neither changes production behaviour;
// each pins an invariant the later steps rely on and fails on a seeded
// violation (see the mutation tables below).

// guardSource is one parsed production file.
type guardSource struct {
	name string
	file *ast.File
}

func parseGuardSources(t *testing.T, sources map[string]string) []guardSource {
	t.Helper()
	fset := token.NewFileSet()
	names := make([]string, 0, len(sources))
	for name := range sources {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]guardSource, 0, len(names))
	for _, name := range names {
		f, e := parser.ParseFile(fset, name, sources[name], 0)
		if e != nil {
			t.Fatal("parse", name, e)
		}
		out = append(out, guardSource{name: name, file: f})
	}
	return out
}

// readGuardSources reads the non-test Go files of this package.
func readGuardSources(t *testing.T) map[string]string {
	t.Helper()
	files, e := filepath.Glob("*.go")
	if e != nil {
		t.Fatal(e)
	}
	out := map[string]string{}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		raw, e := os.ReadFile(name)
		if e != nil {
			t.Fatal(e)
		}
		out[name] = string(raw)
	}
	if len(out) < 50 {
		t.Fatalf("found only %d production files; guard is stale", len(out))
	}
	return out
}

// mutateGuardSource returns a copy of sources with exactly one occurrence of
// old in file replaced, failing if the anchor drifted.
func mutateGuardSource(t *testing.T, sources map[string]string, file, old, new string) map[string]string {
	t.Helper()
	if n := strings.Count(sources[file], old); n != 1 {
		t.Fatalf("mutation anchor in %s occurs %d times; update the guard's mutation table", file, n)
	}
	out := map[string]string{}
	for k, v := range sources {
		out[k] = v
	}
	out[file] = strings.Replace(sources[file], old, new, 1)
	return out
}

func guardCallee(call *ast.CallExpr) string {
	switch f := call.Fun.(type) {
	case *ast.Ident:
		return f.Name
	case *ast.SelectorExpr:
		return f.Sel.Name
	}
	return ""
}

// guardString is the value of a string literal argument, or "".
func guardString(e ast.Expr) string {
	lit, ok := e.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return ""
	}
	s, err := strconv.Unquote(lit.Value)
	if err != nil {
		return ""
	}
	return s
}

// guardAliases records `x := <selector or ident>` definitions in a function so
// that argument expressions compare by what they name, not by spelling.
type guardAliases map[string]string

func newGuardAliases(body *ast.BlockStmt) guardAliases {
	a := guardAliases{}
	ast.Inspect(body, func(n ast.Node) bool {
		s, ok := n.(*ast.AssignStmt)
		if !ok || s.Tok != token.DEFINE || len(s.Lhs) != 1 || len(s.Rhs) != 1 {
			return true
		}
		id, ok := s.Lhs[0].(*ast.Ident)
		if !ok {
			return true
		}
		switch s.Rhs[0].(type) {
		case *ast.SelectorExpr, *ast.Ident:
			a[id.Name] = types.ExprString(s.Rhs[0])
		}
		return true
	})
	return a
}

func (a guardAliases) text(e ast.Expr) string {
	s := types.ExprString(e)
	for range 8 {
		root := s
		if i := strings.IndexAny(s, ".("); i >= 0 {
			root = s[:i]
		}
		alias, ok := a[root]
		if !ok || alias == root {
			return s
		}
		s = alias + s[len(root):]
	}
	return s
}

// guardFuncs maps "file:function" to its declaration.
func guardFuncs(sources []guardSource) map[string]*ast.FuncDecl {
	out := map[string]*ast.FuncDecl{}
	for _, s := range sources {
		for _, d := range s.file.Decls {
			if fn, ok := d.(*ast.FuncDecl); ok && fn.Body != nil {
				out[s.name+":"+fn.Name.Name] = fn
			}
		}
	}
	return out
}

// guardStmtIndex is the index of the top-level statement of body containing n.
func guardStmtIndex(body *ast.BlockStmt, n ast.Node) int {
	for i, s := range body.List {
		if s.Pos() <= n.Pos() && n.End() <= s.End() {
			return i
		}
	}
	return -1
}

func guardCalls(n ast.Node, match func(*ast.CallExpr) bool) []*ast.CallExpr {
	var out []*ast.CallExpr
	ast.Inspect(n, func(n ast.Node) bool {
		if c, ok := n.(*ast.CallExpr); ok && match(c) {
			out = append(out, c)
		}
		return true
	})
	return out
}

// ---------------------------------------------------------------------------
// Guard (a): transition execution authority is signed only with its ledger row.

// transitionLedgerScopes are the execution scopes whose authority is recorded
// in checkpoint_transition_execution_grants (design F5): the resume scope,
// keyed by the resume operation, and the lifecycle scopes, keyed by their
// lifecycle operation through signTransitionLifecycle.
var transitionLedgerScopes = map[string]bool{
	"CheckpointTransitionResumeScope":              true,
	"CheckpointTransitionTerminalScope":            true,
	"CheckpointTransitionDisposalScope":            true,
	"CheckpointTransitionAmbiguousScope":           true,
	"CheckpointTransitionAmbiguousDisposalScope":   true,
	"CheckpointTransitionPredecessorDisposalScope": true,
	"CheckpointTransitionCollectScope":             true,
	"CheckpointTransitionCleanupScope":             true,
}

// transitionUnledgeredScopes confer no durable host authority: prepare grants
// pin read-only sessions held in memory, and ownership observation is a
// read-only probe (design F5, "Prepare").
var transitionUnledgeredScopes = map[string]bool{
	"CheckpointTransitionPrepareScope":                    true,
	"CheckpointTransitionTerminalPrepareScope":            true,
	"CheckpointTransitionDisposalPrepareScope":            true,
	"CheckpointTransitionAmbiguousPrepareScope":           true,
	"CheckpointTransitionAmbiguousDisposalPrepareScope":   true,
	"CheckpointTransitionPredecessorDisposalPrepareScope": true,
	"CheckpointTransitionOwnershipObservationScope":       true,
}

// transitionLedgerSigners are the only functions that sign ledger authority.
// "insert" signs after inserting the row (or reusing the exact row for a
// replay); "existing" re-signs only an exact existing row and returns without
// signing when there is none.
var transitionLedgerSigners = map[string]string{
	"checkpoint_transition_delivery.go:authorizeTransitionResume":                "insert",
	"checkpoint_transition_selection.go:LookupCheckpointTransitionAuthorization": "existing",
	"checkpoint_transition_terminal_delivery.go:signTransitionLifecycle":         "insert",
}

// transitionLifecycleCallers pins every caller of signTransitionLifecycle and
// the lifecycle scope it signs.
var transitionLifecycleCallers = map[string]string{
	"checkpoint_transition_ambiguous_disposal_delivery.go:authorizeTransitionAmbiguousDisposal":     "CheckpointTransitionAmbiguousDisposalScope",
	"checkpoint_transition_ambiguous_delivery.go:authorizeTransitionAmbiguous":                      "CheckpointTransitionAmbiguousScope",
	"checkpoint_transition_cleanup_delivery.go:authorizeTransitionCleanup":                          "CheckpointTransitionCleanupScope",
	"checkpoint_transition_collect_delivery.go:authorizeTransitionCollect":                          "CheckpointTransitionCollectScope",
	"checkpoint_transition_disposal_delivery.go:authorizeTransitionDisposal":                        "CheckpointTransitionDisposalScope",
	"checkpoint_transition_predecessor_disposal_delivery.go:authorizeTransitionPredecessorDisposal": "CheckpointTransitionPredecessorDisposalScope",
	"checkpoint_transition_terminal_delivery.go:authorizeTransitionTerminal":                        "CheckpointTransitionTerminalScope",
}

var (
	transitionLedgerSelect = regexp.MustCompile(`(?s)^SELECT .* FROM checkpoint_transition_execution_grants WHERE operation_id=\$1 AND execution_sha256=\$2$`)
	transitionLedgerInsert = "INSERT INTO checkpoint_transition_execution_grants(operation_id,execution_sha256,"
)

func guardScope(e ast.Expr) (string, bool) {
	sel, ok := e.(*ast.SelectorExpr)
	if !ok {
		return "", false
	}
	pkg, ok := sel.X.(*ast.Ident)
	if !ok || pkg.Name != "executiongrant" {
		return "", false
	}
	return sel.Sel.Name, true
}

// isSignCheckpoint matches a SignCheckpoint call on any receiver, so a signer
// copied into a local, a parameter or an interface value is still a signer.
func isSignCheckpoint(c *ast.CallExpr) bool {
	sel, ok := c.Fun.(*ast.SelectorExpr)
	return ok && sel.Sel.Name == "SignCheckpoint"
}

// guardDirectCallViolations requires every reference to one of the named
// selectors to be the callee of a direct call inside a function declaration.
// A method value (`f := s.signer.SignCheckpoint`), a package-level function
// literal or a reference passed elsewhere would otherwise hide the call from
// the per-function checks.
func guardDirectCallViolations(parsed []guardSource, names ...string) []string {
	watched := map[string]bool{}
	for _, n := range names {
		watched[n] = true
	}
	var out []string
	for _, s := range parsed {
		direct := map[*ast.SelectorExpr]bool{}
		for _, d := range s.file.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			for _, c := range guardCalls(fn.Body, func(c *ast.CallExpr) bool {
				sel, ok := c.Fun.(*ast.SelectorExpr)
				return ok && watched[sel.Sel.Name]
			}) {
				direct[c.Fun.(*ast.SelectorExpr)] = true
			}
		}
		ast.Inspect(s.file, func(n ast.Node) bool {
			if sel, ok := n.(*ast.SelectorExpr); ok && watched[sel.Sel.Name] && !direct[sel] {
				out = append(out, s.name+": "+sel.Sel.Name+" referenced outside a direct call in a function declaration")
			}
			return true
		})
	}
	return out
}

// guardImportViolations refuses a renamed or dot import of executiongrant, so
// scope constants are always spelled executiongrant.<Scope>.
func guardImportViolations(parsed []guardSource) []string {
	var out []string
	for _, s := range parsed {
		for _, im := range s.file.Imports {
			if path, _ := strconv.Unquote(im.Path.Value); strings.HasSuffix(path, "/internal/executiongrant") && im.Name != nil && im.Name.Name != "executiongrant" {
				out = append(out, s.name+": executiongrant imported as "+im.Name.Name)
			}
		}
	}
	return out
}

// guardFencePrologue reports whether fn runs the checkpoint grant prologue
// (checkpointNode: the node row lock through authenticate, then the machine
// row lock, then rebootUnfenced), directly or through a one-level
// transition*Node prologue helper, before limit. Design §4.5 step 1: the node
// row is the lock that serializes grant issuance against the reboot fence.
func guardFencePrologue(fn *ast.FuncDecl, limit ast.Node, funcs map[string]*ast.FuncDecl) bool {
	return len(guardCalls(fn.Body, func(c *ast.CallExpr) bool {
		if c.Pos() >= limit.Pos() {
			return false
		}
		if guardCallee(c) == "checkpointNode" {
			return true
		}
		helper := guardFunc(funcs, guardCallee(c))
		return helper != nil && helper != fn && strings.HasPrefix(helper.Name.Name, "transition") && strings.HasSuffix(helper.Name.Name, "Node") && len(guardCalls(helper.Body, func(c *ast.CallExpr) bool { return guardCallee(c) == "checkpointNode" })) > 0
	})) > 0
}

// checkpointNodeOrdered pins the prologue itself: authenticate (whose body
// takes the node row lock through LockIdentity) is a statement before the
// machine row lock, which is before rebootUnfenced.
func checkpointNodeOrdered(funcs map[string]*ast.FuncDecl) bool {
	fn, auth := guardFunc(funcs, "checkpointNode"), guardFunc(funcs, "authenticate")
	if fn == nil || auth == nil || len(guardCalls(auth.Body, func(c *ast.CallExpr) bool { return guardCallee(c) == "LockIdentity" })) != 1 {
		return false
	}
	at := func(match func(*ast.CallExpr) bool) int {
		calls := guardCalls(fn.Body, match)
		if len(calls) != 1 {
			return -1
		}
		return guardStmtIndex(fn.Body, calls[0])
	}
	a := at(func(c *ast.CallExpr) bool { return guardCallee(c) == "authenticate" })
	m := at(func(c *ast.CallExpr) bool {
		return guardCallee(c) == "QueryRowContext" && len(c.Args) >= 2 && guardString(c.Args[1]) == "SELECT id FROM machines WHERE id=$1 FOR UPDATE"
	})
	u := at(func(c *ast.CallExpr) bool { return guardCallee(c) == "rebootUnfenced" })
	return a >= 0 && m > a && u > m
}

// Require the grant signer to check its error and the commit separately.
// In particular, returning a populated grant alongside tx.Commit() leaks
// a provisional result on rollback or loss of the acknowledgement.
func requireCommitAfter(body *ast.BlockStmt, i int) bool {
	if i < 0 || len(body.List) != i+4 {
		return false
	}
	assign, ok := body.List[i].(*ast.AssignStmt)
	if !ok || len(assign.Lhs) != 2 {
		return false
	}
	grant, problem := types.ExprString(assign.Lhs[0]), types.ExprString(assign.Lhs[1])
	// Compare complete statements, including all error results and the
	// absence of intervening work, in Go's canonical formatting.
	var suffix strings.Builder
	for _, stmt := range body.List[i+1:] {
		if format.Node(&suffix, token.NewFileSet(), stmt) != nil {
			return false
		}
		suffix.WriteByte(' ')
	}
	got := strings.Join(strings.Fields(suffix.String()), " ")
	switch grant + "," + problem {
	case "grant,err":
		return got == "if err != nil { return grant, err } if err = tx.Commit(); err != nil { return executiongrant.Grant{}, err } return grant, nil"
	case "g,e":
		return got == "if e != nil { return g, e } if e = tx.Commit(); e != nil { return executiongrant.Grant{}, e } return g, nil"
	case "g,err":
		if got == "if err != nil { return g, false, err } if err = tx.Commit(); err != nil { return executiongrant.Grant{}, false, err } return g, true, nil" {
			return true
		}
		for _, kind := range []string{"Collect", "Cleanup"} {
			if got == "if err != nil { return e, g, err } if err = tx.Commit(); err != nil { return hostruntime.Transition"+kind+"Execution{}, executiongrant.Grant{}, err } return e, g, nil" {
				return true
			}
		}
	}
	return false
}

// transitionLedgerViolations implements guard (a) over the given sources.
func transitionLedgerViolations(t *testing.T, sources map[string]string) []string {
	t.Helper()
	parsed := parseGuardSources(t, sources)
	funcs := guardFuncs(parsed)
	out := append(guardDirectCallViolations(parsed, "SignCheckpoint", "signTransitionLifecycle"), guardImportViolations(parsed)...)
	if !checkpointNodeOrdered(funcs) {
		out = append(out, "checkpoint_delivery.go:checkpointNode: grant prologue no longer locks the node row, then the machine row, then reads the fence")
	}
	// Every transition scope used in production is classified.
	for _, s := range parsed {
		ast.Inspect(s.file, func(n ast.Node) bool {
			if sel, ok := n.(*ast.SelectorExpr); ok {
				if name, ok := guardScope(sel); ok && strings.HasPrefix(name, "CheckpointTransition") && strings.HasSuffix(name, "Scope") && !transitionLedgerScopes[name] && !transitionUnledgeredScopes[name] {
					out = append(out, s.name+": unclassified transition scope "+name)
				}
			}
			return true
		})
	}
	names := make([]string, 0, len(funcs))
	for name := range funcs {
		names = append(names, name)
	}
	sort.Strings(names)
	signers := map[string]bool{}
	for _, name := range names {
		fn := funcs[name]
		aliases := newGuardAliases(fn.Body)
		for _, sign := range guardCalls(fn.Body, isSignCheckpoint) {
			if len(sign.Args) != 7 {
				out = append(out, name+": unexpected SignCheckpoint arity")
				continue
			}
			scope, constant := guardScope(sign.Args[0])
			if constant && transitionUnledgeredScopes[scope] {
				continue
			}
			if constant && !transitionLedgerScopes[scope] {
				continue // not a transition scope
			}
			if constant && scope != "CheckpointTransitionResumeScope" {
				out = append(out, name+": lifecycle scope "+scope+" signed outside signTransitionLifecycle")
				continue
			}
			// The resume scope, or a non-constant scope (the lifecycle helper).
			signers[name] = true
			mode, pinned := transitionLedgerSigners[name]
			if !pinned {
				out = append(out, name+": unpinned transition ledger signer")
				continue
			}
			i := guardStmtIndex(fn.Body, sign)
			if i < 0 {
				out = append(out, name+": ledger sign is not a top-level statement")
				continue
			}
			if constant && !guardFencePrologue(fn, sign, funcs) {
				out = append(out, name+": ledger grant signed without the checkpointNode fence prologue")
			}
			hash, operation := aliases.text(sign.Args[1]), aliases.text(sign.Args[4])
			out = append(out, transitionLedgerRowViolations(name, fn.Body, aliases, i, mode, hash, operation)...)
			if mode == "insert" && !constant {
				continue // the helper's callers commit; checked below
			}
			if !requireCommitAfter(fn.Body, i) {
				out = append(out, name+": ledger grant not followed only by its error return and tx.Commit()")
			}
		}
		for _, call := range guardCalls(fn.Body, func(c *ast.CallExpr) bool { return guardCallee(c) == "signTransitionLifecycle" }) {
			want, pinned := transitionLifecycleCallers[name]
			scope, _ := guardScope(call.Args[2])
			if !pinned || len(call.Args) != 10 || scope != want || !transitionLedgerScopes[scope] {
				out = append(out, name+": unpinned lifecycle grant "+scope)
				continue
			}
			if i := guardStmtIndex(fn.Body, call); i < 0 || !requireCommitAfter(fn.Body, i) {
				out = append(out, name+": lifecycle grant not followed only by its error return and tx.Commit()")
			}
			if !guardFencePrologue(fn, call, funcs) {
				out = append(out, name+": lifecycle grant signed without the checkpointNode fence prologue")
			}
		}
	}
	for name := range transitionLedgerSigners {
		if !signers[name] {
			out = append(out, name+": pinned ledger signer no longer signs; update the guard")
		}
	}
	for name := range transitionLifecycleCallers {
		if funcs[name] == nil {
			out = append(out, name+": pinned lifecycle caller is gone; update the guard")
		}
	}
	sort.Strings(out)
	return out
}

// transitionLedgerRowViolations requires, before the sign at statement i, an
// exact keyed read of the ledger row for the signed (operation, hash), then
// its no-row branch: mode "insert" inserts that exact key there; mode
// "existing" returns there and inserts nothing.
func transitionLedgerRowViolations(name string, body *ast.BlockStmt, aliases guardAliases, i int, mode, hash, operation string) []string {
	sel := -1
	var errVar string
	for j := 0; j < i; j++ {
		assign, ok := body.List[j].(*ast.AssignStmt)
		if !ok || len(assign.Lhs) != 1 || len(assign.Rhs) != 1 {
			continue
		}
		scan, ok := assign.Rhs[0].(*ast.CallExpr)
		if !ok || guardCallee(scan) != "Scan" {
			continue
		}
		recv, ok := scan.Fun.(*ast.SelectorExpr)
		if !ok {
			continue
		}
		query, ok := recv.X.(*ast.CallExpr)
		if !ok || guardCallee(query) != "QueryRowContext" || len(query.Args) < 4 || !transitionLedgerSelect.MatchString(guardString(query.Args[1])) {
			continue
		}
		if aliases.text(query.Args[2]) != operation || aliases.text(query.Args[3]) != hash {
			return []string{name + ": ledger row read is keyed by another operation or execution than the grant"}
		}
		if types.ExprString(query.Fun) != "tx.QueryRowContext" {
			return []string{name + ": ledger row read outside the signing transaction"}
		}
		sel, errVar = j, types.ExprString(assign.Lhs[0])
	}
	if sel < 0 {
		return []string{name + ": ledger grant signed without an exact keyed read of its row"}
	}
	if sel+1 >= i {
		return []string{name + ": ledger row read has no no-row branch before the grant"}
	}
	branch, ok := body.List[sel+1].(*ast.IfStmt)
	if !ok || types.ExprString(branch.Cond) != "errors.Is("+errVar+", sql.ErrNoRows)" {
		return []string{name + ": ledger row read is not followed by its no-row branch"}
	}
	inserts := guardCalls(branch.Body, func(c *ast.CallExpr) bool {
		return guardCallee(c) == "ExecContext" && len(c.Args) >= 4 && strings.HasPrefix(guardString(c.Args[1]), transitionLedgerInsert)
	})
	// No insert of the ledger may appear anywhere else in the signer.
	all := guardCalls(body, func(c *ast.CallExpr) bool {
		return guardCallee(c) == "ExecContext" && len(c.Args) >= 2 && strings.Contains(guardString(c.Args[1]), "checkpoint_transition_execution_grants")
	})
	if len(all) != len(inserts) {
		return []string{name + ": ledger row written outside its no-row branch"}
	}
	switch mode {
	case "insert":
		if len(inserts) != 1 || aliases.text(inserts[0].Args[2]) != operation || aliases.text(inserts[0].Args[3]) != hash {
			return []string{name + ": no-row branch does not insert the exact ledger row before the grant"}
		}
		if types.ExprString(inserts[0].Fun) != "tx.ExecContext" {
			return []string{name + ": ledger row inserted outside the signing transaction"}
		}
	case "existing":
		if len(inserts) != 0 || len(branch.Body.List) == 0 {
			return []string{name + ": re-signer creates a ledger row"}
		}
		if _, ok := branch.Body.List[len(branch.Body.List)-1].(*ast.ReturnStmt); !ok {
			return []string{name + ": re-signer reaches the grant without an existing row"}
		}
	}
	return nil
}

// TestTransitionGrantSigningRequiresLedgerRow is guard (a) of step 2. Every
// production signature of transition execution authority (the resume scope
// and every lifecycle scope) is made only:
//   - by a pinned signer, after an exact read of the ledger row keyed by the
//     signed operation and execution digest, whose no-row branch either
//     inserts exactly that row (authorizeTransitionResume and the
//     lifecycle-keyed signTransitionLifecycle) or returns without signing
//     (LookupCheckpointTransitionAuthorization's re-sign of an existing row);
//   - followed only by its error return, checked commit and success return, so the
//     grant leaves the control plane only with its committed row.
//
// Outside this package, only the synthetic test-support package
// internal/transitiontest signs the resume scope. The guard's own mutation
// table proves it fails when the insert before a sign is removed, among others.
func TestTransitionGrantSigningRequiresLedgerRow(t *testing.T) {
	sources := readGuardSources(t)
	if v := transitionLedgerViolations(t, sources); len(v) != 0 {
		t.Fatal("transition grant signing guard:\n" + strings.Join(v, "\n"))
	}
	const authorize, lookup, lifecycle = "checkpoint_transition_delivery.go", "checkpoint_transition_selection.go", "checkpoint_transition_terminal_delivery.go"
	for _, m := range []struct{ name, file, old, new string }{
		{"resume grant without its insert", authorize, "if _, e = tx.ExecContext(ctx, `INSERT INTO checkpoint_transition_execution_grants(operation_id,execution_sha256,execution,authorized_at,expires_at) VALUES($1,$2,$3,$4,$5)`, r.Command.OperationID, input.SHA256(), string(body), authorized, until); e != nil {\n\t\t\treturn g, e\n\t\t}", "_ = body"},
		{"resume insert replaced by a read", authorize, "if _, e = tx.ExecContext(ctx, `INSERT INTO checkpoint_transition_execution_grants(", "if _, e = tx.ExecContext(ctx, `SELECT 1 FROM checkpoint_transition_execution_grants WHERE ("},
		{"lifecycle grant without its insert", lifecycle, "if _, err = tx.ExecContext(ctx, `INSERT INTO checkpoint_transition_execution_grants(operation_id,execution_sha256,execution,authorized_at,expires_at) VALUES($1,$2,$3,$4,$5)`, operation, hash, string(raw), authorized, until); err != nil {\n\t\t\treturn zero, err\n\t\t}", ""},
		{"resume insert keyed by another execution", authorize, "VALUES($1,$2,$3,$4,$5)`, r.Command.OperationID, input.SHA256()", "VALUES($1,$2,$3,$4,$5)`, r.Command.OperationID, input.Request.SHA256()"},
		{"resume read keyed by operation only", authorize, "SELECT authorized_at,expires_at FROM checkpoint_transition_execution_grants WHERE operation_id=$1 AND execution_sha256=$2`", "SELECT authorized_at,expires_at FROM checkpoint_transition_execution_grants WHERE operation_id=$1 OR execution_sha256=$2`"},
		{"re-signer signs without a row", lookup, "if errors.Is(err, sql.ErrNoRows) {\n\t\treturn confirmedRelease(g, false, tx.Commit())\n\t}", "if errors.Is(err, sql.ErrNoRows) {\n\t\terr = nil\n\t}"},
		{"re-signer creates the row", lookup, "if errors.Is(err, sql.ErrNoRows) {\n\t\treturn confirmedRelease(g, false, tx.Commit())\n\t}", "if errors.Is(err, sql.ErrNoRows) {\n\t\ttx.ExecContext(ctx, `INSERT INTO checkpoint_transition_execution_grants(operation_id,execution_sha256) VALUES($1,$2)`, input.Request.Command.Identity.OperationID, input.SHA256())\n\t\treturn confirmedRelease(g, false, tx.Commit())\n\t}"},
		{"resume grant returned without commit", authorize, "if e = tx.Commit(); e != nil {\n\t\treturn executiongrant.Grant{}, e\n\t}\n\treturn g, nil", "return g, nil"},
		{"resume grant on commit error", authorize, "return executiongrant.Grant{}, e\n\t}\n\treturn g, nil", "return g, e\n\t}\n\treturn g, nil"},
		{"lookup claims a row on commit error", lookup, "return executiongrant.Grant{}, false, err", "return executiongrant.Grant{}, true, err"},
		{"lifecycle grant on commit error", lifecycle, "return executiongrant.Grant{}, err\n\t}\n\treturn grant, nil", "return grant, err\n\t}\n\treturn grant, nil"},
		{"lifecycle scope signed directly", "checkpoint_transition_collect_delivery.go", "s.signTransitionLifecycle(ctx, tx, executiongrant.CheckpointTransitionCollectScope, cp.NodeID, op.Command.Resume.Command.Identity.NodeGenerationSHA256, id, e.SHA256(), e, now, e.ExpiresAt)", "s.signer.SignCheckpoint(executiongrant.CheckpointTransitionCollectScope, e.SHA256(), cp.NodeID, op.Command.Resume.Command.Identity.NodeGenerationSHA256, id, now, e.ExpiresAt)"},
		{"lifecycle row inserted outside the signing transaction", lifecycle, "if _, err = tx.ExecContext(ctx, `INSERT INTO checkpoint_transition_execution_grants(", "if _, err = s.db.ExecContext(ctx, `INSERT INTO checkpoint_transition_execution_grants("},
		{"collect grant without the fence prologue", "checkpoint_transition_collect_delivery.go", "checkpointNode(ctx, tx, leaf, op.CheckpointID)", "readCheckpointUnlocked(ctx, tx, op.CheckpointID)"},
		{"grant prologue without the node lock", "checkpoint_delivery.go", "if e := authenticate(ctx, tx, leaf, node); e != nil {", "if e := error(nil); e != nil {"},
		{"grant prologue reads the fence before the node lock", "checkpoint_delivery.go", "if e := authenticate(ctx, tx, leaf, node); e != nil {", "if e := rebootUnfenced(ctx, tx, machine); e != nil {\n\t\treturn empty, e\n\t}\n\tif e := authenticate(ctx, tx, leaf, node); e != nil {"},
	} {
		t.Run(m.name, func(t *testing.T) {
			v := transitionLedgerViolations(t, mutateGuardSource(t, sources, m.file, m.old, m.new))
			if len(v) == 0 {
				t.Fatal("guard accepted the seeded violation")
			}
			t.Log(strings.Join(v, "; "))
		})
	}
	// Seeded files: a new signer, and the ways a sign call could hide from a
	// per-function scan (a copied signer, an interface value, a method value,
	// a package-level closure, a renamed import).
	for _, m := range []struct{ name, src string }{
		{"new resume signer", "func (s *Store) seeded(input any) {\n\ts.signer.SignCheckpoint(executiongrant.CheckpointTransitionResumeScope, \"h\", \"n\", \"g\", \"o\", now, now)\n}\n"},
		{"signer copied into a local", "func (s *Store) seeded() {\n\tsigner := s.signer\n\tsigner.SignCheckpoint(executiongrant.CheckpointTransitionResumeScope, \"h\", \"n\", \"g\", \"o\", now, now)\n}\n"},
		{"signer passed as an interface", "func seeded(g interface {\n\tSignCheckpoint(scope, hash, node, generation, operation string, now, until time.Time) (executiongrant.Grant, error)\n}) {\n\tg.SignCheckpoint(executiongrant.CheckpointTransitionCollectScope, \"h\", \"n\", \"g\", \"o\", now, now)\n}\n"},
		{"sign method value", "func (s *Store) seeded() {\n\tsign := s.signer.SignCheckpoint\n\tsign(executiongrant.CheckpointTransitionResumeScope, \"h\", \"n\", \"g\", \"o\", now, now)\n}\n"},
		{"package-level signing closure", "var seeded = func(s *Store) {\n\ts.signer.SignCheckpoint(executiongrant.CheckpointTransitionResumeScope, \"h\", \"n\", \"g\", \"o\", now, now)\n}\n"},
		{"lifecycle helper method value", "func (s *Store) seeded(ctx context.Context, tx *sql.Tx) {\n\tsign := s.signTransitionLifecycle\n\tsign(ctx, tx, executiongrant.CheckpointTransitionCollectScope, \"n\", \"g\", \"o\", \"h\", nil, now, now)\n}\n"},
		{"renamed executiongrant import", "import eg \"github.com/shapehost/shapebox/internal/executiongrant\"\n\nvar _ = eg.CheckpointTransitionResumeScope\n"},
	} {
		t.Run(m.name, func(t *testing.T) {
			mutated := map[string]string{}
			for k, v := range sources {
				mutated[k] = v
			}
			mutated["seeded_signer.go"] = "package machines\n\n" + m.src
			v := transitionLedgerViolations(t, mutated)
			if len(v) == 0 {
				t.Fatal("guard accepted the seeded signer")
			}
			t.Log(strings.Join(v, "; "))
		})
	}
	t.Run("new transition scope", func(t *testing.T) {
		mutated := mutateGuardSource(t, sources, "checkpoint_transition_collect_delivery.go", "executiongrant.CheckpointTransitionCollectScope", "executiongrant.CheckpointTransitionCollectNowScope")
		if v := transitionLedgerViolations(t, mutated); len(v) == 0 {
			t.Fatal("guard accepted an unclassified transition scope")
		}
	})

	// Outside this package, only internal/transitiontest (synthetic contract
	// inputs for transport tests; no host access or execution authority) signs
	// transition ledger scopes.
	root, e := filepath.Abs("../..")
	if e != nil {
		t.Fatal(e)
	}
	var outside []string
	e = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if n := d.Name(); n == ".git" || n == "vendor" || n == "node_modules" || n == "testdata" {
				return filepath.SkipDir
			}
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") || filepath.Dir(rel) == filepath.Join("internal", "machines") {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil || !strings.Contains(string(raw), "SignCheckpoint") {
			return err
		}
		f, err := parser.ParseFile(token.NewFileSet(), path, raw, 0)
		if err != nil {
			return err
		}
		// Any SignCheckpoint reference that is not a direct call with a
		// constant, non-ledger, non-transition scope is listed, so a copied
		// signer, a variable scope or a method value cannot hide one.
		calls := map[*ast.SelectorExpr]*ast.CallExpr{}
		for _, c := range guardCalls(f, isSignCheckpoint) {
			calls[c.Fun.(*ast.SelectorExpr)] = c
		}
		ast.Inspect(f, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "SignCheckpoint" {
				return true
			}
			c := calls[sel]
			if c == nil || len(c.Args) == 0 {
				outside = append(outside, filepath.ToSlash(rel)+":SignCheckpoint value")
				return true
			}
			scope, ok := guardScope(c.Args[0])
			if !ok {
				outside = append(outside, filepath.ToSlash(rel)+":"+types.ExprString(c.Args[0]))
			} else if transitionLedgerScopes[scope] || (strings.HasPrefix(scope, "CheckpointTransition") && !transitionUnledgeredScopes[scope]) {
				outside = append(outside, filepath.ToSlash(rel)+":"+scope)
			}
			return true
		})
		return nil
	})
	if e != nil {
		t.Fatal(e)
	}
	if fmt.Sprint(outside) != "[internal/transitiontest/fixture.go:CheckpointTransitionResumeScope]" {
		t.Fatal("transition ledger scopes signed outside the control plane:", outside)
	}
}

// ---------------------------------------------------------------------------
// Guard (b): every machine incarnation is created on a qualified generation.

// incarnationInsertPattern also matches a schema-qualified or quoted table
// and MERGE or COPY, so a new site cannot escape by spelling.
// incarnationFragmentPattern catches SQL assembled from fragments: a string
// literal that starts with the table name.
var (
	incarnationInsertPattern   = regexp.MustCompile(`(?i)\b(?:insert\s+into|merge\s+into|copy)\s+(?:"?public"?\s*\.\s*)?"?machine_incarnations\b`)
	incarnationFragmentPattern = regexp.MustCompile(`(?i)^\s*(?:"?public"?\s*\.\s*)?"?machine_incarnations\b`)
)

// readyGenerationSQL is the Ready-generation read every direct site performs:
// the node's reported generation, joined to its current qualification
// (qualification_id is set only by an accepted qualification) through the
// Ready node_inventory view, which requires that qualification to be of the
// reported generation (migrations/0007_node_artifact_policy.sql).
func readyGenerationSQL(s string) bool {
	for _, want := range []string{"SELECT n.reported_generation FROM nodes n JOIN node_inventory v ON v.id=n.id JOIN node_qualifications q ON q.id=n.qualification_id", "v.state='Ready'", "v.readiness_scope='linux_microvm'"} {
		if !strings.Contains(s, want) {
			return false
		}
	}
	return true
}

// incarnationSite is one pinned INSERT INTO machine_incarnations: the
// expression bound to node_generation_sha256 and the proof, before the
// insert, that it is a Ready (accepted, current) qualified generation.
//
// writes pins, in source order, every write in the function (closures
// included) to the tracked expressions that carry the generation, and
// writesBefore names the call that every write before the insert must
// precede (the insert itself when empty). A reassignment between the proof
// and the insert therefore changes the pinned list and is reported.
type incarnationSite struct {
	generation   string
	proof        func(fn *ast.FuncDecl, aliases guardAliases, insert ast.Node, funcs map[string]*ast.FuncDecl) bool
	tracked      []string
	writes       []string
	writesBefore string
}

type guardWrite struct {
	text string
	pos  token.Pos
}

// guardWrites lists every write in fn to one of the tracked expressions: an
// assignment or definition, a var declaration with a value, a range
// variable, or its address taken (Scan(&x), Unmarshal(raw, &x)).
func guardWrites(fn *ast.FuncDecl, tracked []string) []guardWrite {
	want := map[string]bool{}
	for _, t := range tracked {
		want[t] = true
	}
	join := func(es []ast.Expr) string {
		parts := make([]string, len(es))
		for i, e := range es {
			parts[i] = types.ExprString(e)
		}
		return strings.Join(parts, ", ")
	}
	var out []guardWrite
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.AssignStmt:
			for _, l := range x.Lhs {
				if want[types.ExprString(l)] {
					out = append(out, guardWrite{join(x.Lhs) + " " + x.Tok.String() + " " + join(x.Rhs), x.Pos()})
					break
				}
			}
		case *ast.ValueSpec:
			for _, id := range x.Names {
				if want[id.Name] && len(x.Values) > 0 {
					out = append(out, guardWrite{"var " + id.Name + " = " + join(x.Values), x.Pos()})
					break
				}
			}
		case *ast.RangeStmt:
			for _, e := range []ast.Expr{x.Key, x.Value} {
				if e != nil && want[types.ExprString(e)] {
					out = append(out, guardWrite{"range " + types.ExprString(e), x.Pos()})
				}
			}
		case *ast.UnaryExpr:
			if x.Op == token.AND && want[types.ExprString(x.X)] {
				out = append(out, guardWrite{"&" + types.ExprString(x.X), x.Pos()})
			}
		}
		return true
	})
	return out
}

// The shared selector may probe skipped nodes without locking. Only a
// successful locked fit can return a node and generation to either caller.
func qualifiedPlacement(fn *ast.FuncDecl, _ guardAliases, insert ast.Node, funcs map[string]*ast.FuncDecl) bool {
	selector := funcs["placement.go:selectPlacement"]
	if selector == nil {
		return false
	}
	writes := guardWrites(selector, []string{"generation", "fits"})
	if len(writes) != 1 || writes[0].text != "generation, ok, err := fits(candidate, true)" {
		return false
	}
	var success *ast.ReturnStmt
	valid := true
	ast.Inspect(selector.Body, func(n ast.Node) bool {
		switch stmt := n.(type) {
		case *ast.BlockStmt:
			list := stmt.List
			if len(list) < 3 || list[len(list)-3].Pos() != writes[0].pos {
				break
			}
			var suffix strings.Builder
			for _, s := range list[len(list)-3:] {
				if format.Node(&suffix, token.NewFileSet(), s) != nil {
					valid = false
					return false
				}
				suffix.WriteByte(' ')
			}
			if strings.Join(strings.Fields(suffix.String()), " ") != `generation, ok, err := fits(candidate, true) if err != nil { return "", "", err } if ok { return candidate, generation, nil }` {
				valid = false
				return false
			}
			if branch, ok := list[len(list)-1].(*ast.IfStmt); ok && len(branch.Body.List) == 1 {
				success, _ = branch.Body.List[0].(*ast.ReturnStmt)
			}
		case *ast.ReturnStmt:
			if stmt != success && (len(stmt.Results) != 3 || types.ExprString(stmt.Results[0]) != `""` || types.ExprString(stmt.Results[1]) != `""` || types.ExprString(stmt.Results[2]) == "nil") {
				valid = false
			}
		}
		return true
	})
	// The caller must pass the same closure that performs the Ready scan.
	bindings := guardWrites(fn, []string{"fits", "selectPlacement"})
	calls := guardCalls(fn.Body, func(c *ast.CallExpr) bool { return guardCallee(c) == "selectPlacement" })
	return valid && success != nil && len(bindings) == 1 && len(calls) == 1 &&
		bindings[0].pos < calls[0].Pos() && calls[0].Pos() < insert.Pos()
}

// readyClosureReturns: create selects its node through the fits closure,
// which scans the Ready generation and returns only it (or "" when the node
// does not fit); the outer generation is assigned only from that result.
func readyClosureReturns(fn *ast.FuncDecl, _ guardAliases, _ ast.Node, _ map[string]*ast.FuncDecl) bool {
	var lit *ast.FuncLit
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if a, ok := n.(*ast.AssignStmt); ok && len(a.Lhs) == 1 && len(a.Rhs) == 1 && types.ExprString(a.Lhs[0]) == "fits" {
			lit, _ = a.Rhs[0].(*ast.FuncLit)
		}
		return true
	})
	if lit == nil || !readyScanBefore("generation")(&ast.FuncDecl{Body: lit.Body}, nil, &ast.Ident{NamePos: lit.Body.Rbrace}, nil) {
		return false
	}
	ready, other := 0, 0
	ast.Inspect(lit.Body, func(n ast.Node) bool {
		if _, ok := n.(*ast.FuncLit); ok {
			return false
		}
		if r, ok := n.(*ast.ReturnStmt); ok && len(r.Results) > 0 {
			switch types.ExprString(r.Results[0]) {
			case "generation":
				ready++
			case `""`:
			default:
				other++
			}
		}
		return true
	})
	return ready == 1 && other == 0
}

// readyScanBefore: a Ready-generation read scanned into &v before n.
func readyScanBefore(v string) func(*ast.FuncDecl, guardAliases, ast.Node, map[string]*ast.FuncDecl) bool {
	return func(fn *ast.FuncDecl, _ guardAliases, insert ast.Node, _ map[string]*ast.FuncDecl) bool {
		return len(guardCalls(fn.Body, func(c *ast.CallExpr) bool {
			if guardCallee(c) != "Scan" || c.Pos() > insert.Pos() || len(c.Args) != 1 || types.ExprString(c.Args[0]) != "&"+v {
				return false
			}
			recv, ok := c.Fun.(*ast.SelectorExpr)
			if !ok {
				return false
			}
			q, ok := recv.X.(*ast.CallExpr)
			return ok && guardCallee(q) == "QueryRowContext" && len(q.Args) >= 2 && readyGenerationSQL(guardString(q.Args[1]))
		})) > 0
	}
}

// eligibleBefore: a call `helper(ctx, tx, c...)` before n whose helper, by
// its pinned body, requires c.NodeGeneration to be the Ready generation.
func eligibleBefore(helper string) func(*ast.FuncDecl, guardAliases, ast.Node, map[string]*ast.FuncDecl) bool {
	return func(fn *ast.FuncDecl, _ guardAliases, insert ast.Node, funcs map[string]*ast.FuncDecl) bool {
		return incarnationHelperQualified(helper, funcs) && len(guardCalls(fn.Body, func(c *ast.CallExpr) bool {
			return guardCallee(c) == helper && c.Pos() < insert.Pos() && len(c.Args) >= 3 && types.ExprString(c.Args[2]) == "c"
		})) > 0
	}
}

func guardFunc(funcs map[string]*ast.FuncDecl, name string) *ast.FuncDecl {
	for k, fn := range funcs {
		if strings.HasSuffix(k, ":"+name) {
			return fn
		}
	}
	return nil
}

// incarnationHelperQualified pins the bodies of the eligibility helpers the
// resume and cold-recovery sites rely on.
func incarnationHelperQualified(helper string, funcs map[string]*ast.FuncDecl) bool {
	fn := guardFunc(funcs, helper)
	if fn == nil {
		return false
	}
	switch helper {
	case "checkpointResumeEligible", "checkpointColdEligible":
		// Delegates to the strict launch policy for the same command, without
		// rewriting its generation.
		rewrites := false
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			if a, ok := n.(*ast.AssignStmt); ok {
				for _, l := range a.Lhs {
					if types.ExprString(l) == "c.NodeGeneration" {
						rewrites = true
					}
				}
			}
			return true
		})
		return !rewrites && incarnationHelperQualified("checkpointLaunchEligible", funcs) && len(guardCalls(fn.Body, func(c *ast.CallExpr) bool {
			return guardCallee(c) == "checkpointLaunchEligible" && len(c.Args) == 4 && types.ExprString(c.Args[2]) == "c"
		})) == 1
	case "checkpointLaunchEligible":
		// A Ready-generation read into generation, refused unless it is the
		// command's generation.
		compared := false
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			if s, ok := n.(*ast.IfStmt); ok && types.ExprString(s.Cond) == "generation != c.NodeGeneration" && len(s.Body.List) == 1 {
				if _, ok := s.Body.List[0].(*ast.ReturnStmt); ok {
					compared = true
				}
			}
			return true
		})
		return compared && len(guardCalls(fn.Body, func(c *ast.CallExpr) bool {
			if guardCallee(c) != "Scan" || len(c.Args) != 1 || types.ExprString(c.Args[0]) != "&generation" {
				return false
			}
			recv, ok := c.Fun.(*ast.SelectorExpr)
			if !ok {
				return false
			}
			q, ok := recv.X.(*ast.CallExpr)
			return ok && guardCallee(q) == "QueryRowContext" && len(q.Args) >= 2 && readyGenerationSQL(guardString(q.Args[1]))
		})) == 1
	}
	return false
}

// transitionTargetQualified: admission builds the command whose generation is
// the preparation's target, after transitionPreparationFresh, which requires
// the node's current Ready qualification to be exactly that target.
func transitionTargetQualified(fn *ast.FuncDecl, _ guardAliases, insert ast.Node, funcs map[string]*ast.FuncDecl) bool {
	fresh := guardCalls(fn.Body, func(c *ast.CallExpr) bool {
		return guardCallee(c) == "transitionPreparationFresh" && c.Pos() < insert.Pos() && len(c.Args) == 3 && types.ExprString(c.Args[2]) == "prep"
	})
	build := guardCalls(fn.Body, func(c *ast.CallExpr) bool {
		return guardCallee(c) == "buildTransitionCommand" && c.Pos() < insert.Pos() && len(c.Args) >= 3 && types.ExprString(c.Args[2]) == "prep"
	})
	if len(fresh) != 1 || len(build) != 1 || fresh[0].Pos() > build[0].Pos() {
		return false
	}
	builder, preparation, qualifications := guardFunc(funcs, "buildTransitionCommand"), guardFunc(funcs, "transitionPreparationFresh"), guardFunc(funcs, "transitionQualificationsFresh")
	if builder == nil || preparation == nil || qualifications == nil {
		return false
	}
	var assigned []string
	ast.Inspect(builder.Body, func(n ast.Node) bool {
		if a, ok := n.(*ast.AssignStmt); ok && len(a.Lhs) == 1 && len(a.Rhs) == 1 && types.ExprString(a.Lhs[0]) == "c.NodeGeneration" {
			assigned = append(assigned, types.ExprString(a.Rhs[0]))
		}
		return true
	})
	if fmt.Sprint(assigned) != "[prep.Evidence.TargetNodeGenerationSHA256]" {
		return false
	}
	if len(guardCalls(preparation.Body, func(c *ast.CallExpr) bool {
		return guardCallee(c) == "transitionQualificationsFresh" && len(c.Args) == 4 && types.ExprString(c.Args[2]) == "r"
	})) != 1 {
		return false
	}
	return len(guardCalls(qualifications.Body, func(c *ast.CallExpr) bool {
		if guardCallee(c) != "QueryRowContext" || len(c.Args) < 4 {
			return false
		}
		s := guardString(c.Args[1])
		return strings.Contains(s, "JOIN node_inventory v ON v.id=n.id JOIN node_qualifications q ON q.id=n.qualification_id") && strings.Contains(s, "n.reported_generation=$2 AND q.generation_sha256=$2 AND v.state='Ready'") && types.ExprString(c.Args[3]) == "r.Evidence.TargetNodeGenerationSHA256"
	})) == 1
}

func allOf(proofs ...func(*ast.FuncDecl, guardAliases, ast.Node, map[string]*ast.FuncDecl) bool) func(*ast.FuncDecl, guardAliases, ast.Node, map[string]*ast.FuncDecl) bool {
	return func(fn *ast.FuncDecl, a guardAliases, n ast.Node, funcs map[string]*ast.FuncDecl) bool {
		for _, p := range proofs {
			if !p(fn, a, n, funcs) {
				return false
			}
		}
		return true
	}
}

// assignedBefore: `lhs = rhs` (by expression text) before n.
func assignedBefore(lhs, rhs string) func(*ast.FuncDecl, guardAliases, ast.Node, map[string]*ast.FuncDecl) bool {
	return func(fn *ast.FuncDecl, _ guardAliases, n ast.Node, _ map[string]*ast.FuncDecl) bool {
		found := false
		ast.Inspect(fn.Body, func(x ast.Node) bool {
			if a, ok := x.(*ast.AssignStmt); ok && a.Pos() < n.Pos() && len(a.Lhs) == 1 && len(a.Rhs) == 1 && types.ExprString(a.Lhs[0]) == lhs && types.ExprString(a.Rhs[0]) == rhs {
				found = true
			}
			return true
		})
		return found
	}
}

// incarnationSites are the 8 places that create machine incarnations today
// (design §4.2). A new site fails the guard until it is pinned here with its
// proof of an accepted, current qualification.
var incarnationSites = map[string]incarnationSite{
	"checkpoint_damage_apply.go:applyDamageStartup": {"generation", readyScanBefore("generation"), []string{"generation"}, []string{"&generation"}, ""},
	"admission.go:createOnce": {"generation", allOf(readyScanBefore("generation"), readyClosureReturns, qualifiedPlacement), []string{"generation", "node"},
		[]string{"&generation", "node, generation, e := selectPlacement(ctx, tx, spec.Pool, fits)"}, ""},
	"snapshot_restore.go:RestoreSnapshot": {"generation", readyScanBefore("generation"), []string{"generation"},
		[]string{"&generation"}, ""},
	"publication_restore.go:restorePublicationOnce": {"generation", allOf(readyScanBefore("generation"), readyClosureReturns, qualifiedPlacement), []string{"generation", "node"},
		[]string{"&generation", "node, generation, e := selectPlacement(ctx, tx, spec.Pool, fits)"}, ""},
	"restart.go:Start": {"generation", readyScanBefore("generation"), []string{"generation"},
		[]string{"&generation"}, ""},
	"checkpoint_resume.go:resumeTx": {"c.NodeGeneration", eligibleBefore("checkpointResumeEligible"), []string{"c", "c.NodeGeneration"},
		[]string{"c := old", "&c"}, "checkpointResumeEligible"},
	"checkpoint_cold.go:ColdRecoverCheckpoint": {"currentGeneration", allOf(assignedBefore("c.NodeGeneration", "currentGeneration"), eligibleBefore("checkpointColdEligible")), []string{"currentGeneration", "c", "c.NodeGeneration"},
		[]string{"&currentGeneration", "c := old", "c.NodeGeneration = currentGeneration"}, "checkpointColdEligible"},
	"checkpoint_transition_admission.go:admitCheckpointTransitionTx": {"c.NodeGeneration", transitionTargetQualified, []string{"c", "c.NodeGeneration"},
		[]string{"c, e := buildTransitionCommand(old, r, prep, policy, operation, assignment, transitionID, now)"}, ""},
}

// incarnationGenerationArg is the argument bound to node_generation_sha256.
func incarnationGenerationArg(call *ast.CallExpr) (ast.Expr, bool) {
	sql := guardString(call.Args[1])
	open, close := strings.Index(sql, "("), strings.Index(sql, ")")
	values := strings.Index(sql, "VALUES(")
	if open < 0 || close < open || values < 0 {
		return nil, false
	}
	columns := strings.Split(sql[open+1:close], ",")
	list := sql[values+len("VALUES("):]
	list = list[:strings.Index(list, ")")]
	placeholders := strings.Split(list, ",")
	if len(columns) != len(placeholders) {
		return nil, false
	}
	for i, c := range columns {
		if strings.TrimSpace(c) != "node_generation_sha256" {
			continue
		}
		p := strings.TrimSpace(placeholders[i])
		n, err := strconv.Atoi(strings.TrimPrefix(p, "$"))
		if !strings.HasPrefix(p, "$") || err != nil || n < 1 || 1+n >= len(call.Args) {
			return nil, false
		}
		return call.Args[1+n], true
	}
	return nil, false
}

// incarnationViolations implements guard (b) over the given sources.
func incarnationViolations(t *testing.T, sources map[string]string) []string {
	t.Helper()
	parsed := parseGuardSources(t, sources)
	funcs := guardFuncs(parsed)
	var out []string
	found := map[string]bool{}
	for _, s := range parsed {
		// Any string literal naming an incarnation insert must be the SQL of
		// an ExecContext inside a function body, so it cannot hide in a
		// constant, fragment or helper.
		literals := 0
		ast.Inspect(s.file, func(n ast.Node) bool {
			if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING {
				if incarnationInsertPattern.MatchString(guardString(lit)) {
					literals++
				}
				if incarnationFragmentPattern.MatchString(guardString(lit)) {
					out = append(out, s.name+": machine incarnation SQL assembled from fragments")
				}
			}
			return true
		})
		calls := 0
		for _, d := range s.file.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			name := s.name + ":" + fn.Name.Name
			for _, call := range guardCalls(fn.Body, func(c *ast.CallExpr) bool {
				return len(c.Args) >= 2 && incarnationInsertPattern.MatchString(guardString(c.Args[1]))
			}) {
				calls++
				site, pinned := incarnationSites[name]
				if !pinned || guardCallee(call) != "ExecContext" {
					out = append(out, name+": unpinned machine incarnation insert")
					continue
				}
				found[name] = true
				arg, ok := incarnationGenerationArg(call)
				aliases := newGuardAliases(fn.Body)
				if !ok || types.ExprString(arg) != site.generation {
					out = append(out, name+": incarnation generation is not the pinned qualified value")
					continue
				}
				if !site.proof(fn, aliases, call, funcs) {
					out = append(out, name+": incarnation inserted without proving its generation is the Ready qualified one")
				}
				limit := call.Pos()
				if site.writesBefore != "" {
					limit = token.NoPos
					for _, c := range guardCalls(fn.Body, func(c *ast.CallExpr) bool { return guardCallee(c) == site.writesBefore }) {
						if limit == token.NoPos {
							limit = c.Pos()
						}
					}
				}
				var writes []string
				for _, w := range guardWrites(fn, site.tracked) {
					writes = append(writes, w.text)
					if w.pos >= limit && w.pos < call.Pos() {
						out = append(out, name+": incarnation generation written after its proof: "+w.text)
					}
				}
				if fmt.Sprintf("%q", writes) != fmt.Sprintf("%q", site.writes) {
					out = append(out, fmt.Sprintf("%s: writes to the incarnation generation changed: %q", name, writes))
				}
			}
		}
		if literals != calls {
			out = append(out, s.name+": machine incarnation insert SQL outside a direct ExecContext")
		}
	}
	for name := range incarnationSites {
		if !found[name] {
			out = append(out, name+": pinned incarnation site is gone; update the guard")
		}
	}
	sort.Strings(out)
	return out
}

// TestEveryMachineIncarnationIsOnAQualifiedGeneration is guard (b) of step 2
// (design §4.2): each of the 8 INSERT INTO machine_incarnations sites binds
// node_generation_sha256 to a value proven, before the insert in the same
// transaction, to be the node's current Ready generation, whose qualification
// is accepted. This is a test-only guard: the design adds the
// generation_unqualified registration refusal in step 3b, and no existing
// valid path can create an incarnation on an unqualified generation (pinned on
// the real paths by assertIncarnationsQualified in the lineage fixture).
// Outside this package no Go code inserts incarnations, and the only SQL that
// does is the historical 0014 backfill.
func TestEveryMachineIncarnationIsOnAQualifiedGeneration(t *testing.T) {
	sources := readGuardSources(t)
	if v := incarnationViolations(t, sources); len(v) != 0 {
		t.Fatal("incarnation qualification guard:\n" + strings.Join(v, "\n"))
	}
	for _, m := range []struct{ name, file, old, new string }{
		{"create without the Ready read", "admission.go", "AND v.state='Ready' AND v.readiness_scope='linux_microvm' AND q.receipt->'host_generation'->'artifacts'=$3::jsonb`, candidate, spec.Pool", "AND q.receipt->'host_generation'->'artifacts'=$3::jsonb`, candidate, spec.Pool"},
		{"snapshot restore on another generation", "snapshot_restore.go", "VALUES($1,$2,$3,$4,1,1,$5)`, op, machine, node, assignment, generation)", "VALUES($1,$2,$3,$4,1,1,$5)`, op, machine, node, assignment, m.NodeGeneration)"},
		{"resume without eligibility", "checkpoint_resume.go", "if e = checkpointResumeEligible(ctx, tx, c); e != nil {", "if e = checkpointNetworkSource(ctx, tx, c); e != nil {"},
		{"launch eligibility ignores the generation", "checkpoint_resume.go", "if generation != c.NodeGeneration {", "if generation == \"\" {"},
		{"damage recovery on an unchecked generation", "checkpoint_damage_apply.go", "next.Generation, generation, next.PreviousOperationID)", "next.Generation, next.NodeGeneration, next.PreviousOperationID)"},
		{"cold recovery on an unchecked generation", "checkpoint_cold.go", "c.NodeGeneration = currentGeneration", "c.NodeGeneration = old.NodeGeneration"},
		{"transition on an unvalidated target", "checkpoint_transition_admission.go", "c.NodeGeneration = prep.Evidence.TargetNodeGenerationSHA256", "c.NodeGeneration = old.NodeGeneration"},
		{"transition qualification not of the target", "checkpoint_transition_preparation.go", "r.Evidence.NodeID, r.Evidence.TargetNodeGenerationSHA256, r.ArtifactPolicyID", "r.Evidence.NodeID, r.Evidence.SourceNodeGenerationSHA256, r.ArtifactPolicyID"},
		{"restart insert moved behind a constant", "restart.go", "tx.ExecContext(ctx, `INSERT INTO machine_incarnations(operation_id,machine_id,node_id,assignment_id,generation,assignment_epoch,node_generation_sha256,previous_operation_id) VALUES($1,$2,$3,$4,$5,1,$6,$7)`,", "tx.ExecContext(ctx, restartIncarnationSQL,"},
		{"create generation reassigned after the Ready read", "admission.go", "node, generation, e := selectPlacement(ctx, tx, spec.Pool, fits)", "node, generation, e := selectPlacement(ctx, tx, spec.Pool, fits)\n generation = spec.Pool"},
		{"placement accepts unlocked candidate", "placement.go", "generation, ok, err := fits(candidate, true)", "generation, ok, err := fits(candidate, false)"},
		{"placement returns unchecked generation", "placement.go", "return candidate, generation, nil", "return candidate, pool, nil"},
		{"placement bypasses locked fit", "placement.go", "if !contended {", "if candidate != pool {return candidate,pool,nil}; if !contended {"},
		{"placement ignores failed fit", "placement.go", "if ok {", "if !ok {"},
		{"create fits returns an unchecked generation", "admission.go", "return generation, true, nil", "return candidate, true, nil"},
		{"cold generation rewritten after eligibility", "checkpoint_cold.go", "if _, e = tx.ExecContext(ctx, `INSERT INTO machine_incarnations(", "currentGeneration = old.NodeGeneration\n\tif _, e = tx.ExecContext(ctx, `INSERT INTO machine_incarnations("},
		{"resume command replaced after eligibility", "checkpoint_resume.go", "if _, e = tx.ExecContext(ctx, `INSERT INTO machine_incarnations(", "c = old\n\tif _, e = tx.ExecContext(ctx, `INSERT INTO machine_incarnations("},
		{"snapshot restore generation decoded after the Ready read", "snapshot_restore.go", "if _, e = tx.ExecContext(ctx, `INSERT INTO machine_incarnations(", "json.Unmarshal(raw, &generation)\n\tif _, e = tx.ExecContext(ctx, `INSERT INTO machine_incarnations("},
	} {
		t.Run(m.name, func(t *testing.T) {
			mutated := mutateGuardSource(t, sources, m.file, m.old, m.new)
			if m.file == "restart.go" {
				mutated["restart_sql.go"] = "package machines\nconst restartIncarnationSQL = `INSERT INTO machine_incarnations(operation_id) VALUES($1)`\n"
			}
			v := incarnationViolations(t, mutated)
			if len(v) == 0 {
				t.Fatal("guard accepted the seeded violation")
			}
			t.Log(strings.Join(v, "; "))
		})
	}
	for _, m := range []struct{ name, src string }{
		{"new incarnation site", "func seeded(tx *sql.Tx, ctx context.Context, generation string) {\n\ttx.ExecContext(ctx, `INSERT INTO machine_incarnations(operation_id,machine_id,node_id,assignment_id,generation,assignment_epoch,node_generation_sha256) VALUES($1,$2,$3,$4,1,1,$5)`, \"o\", \"m\", \"n\", \"a\", generation)\n}\n"},
		{"schema-qualified new site", "func seeded(tx *sql.Tx, ctx context.Context, generation string) {\n\ttx.ExecContext(ctx, `INSERT INTO public.machine_incarnations(operation_id,node_generation_sha256) VALUES($1,$2)`, \"o\", generation)\n}\n"},
		{"quoted table in a new site", "func seeded(tx *sql.Tx, ctx context.Context, generation string) {\n\ttx.ExecContext(ctx, `insert into \"machine_incarnations\"(operation_id,node_generation_sha256) values($1,$2)`, \"o\", generation)\n}\n"},
		{"insert assembled from fragments", "func seeded(tx *sql.Tx, ctx context.Context, generation string) {\n\ttx.ExecContext(ctx, \"INSERT INTO \"+\"machine_incarnations(operation_id,node_generation_sha256) VALUES($1,$2)\", \"o\", generation)\n}\n"},
	} {
		t.Run(m.name, func(t *testing.T) {
			mutated := map[string]string{}
			for k, v := range sources {
				mutated[k] = v
			}
			mutated["seeded_incarnation.go"] = "package machines\n\n" + m.src
			v := incarnationViolations(t, mutated)
			if len(v) == 0 {
				t.Fatal("guard accepted the seeded incarnation site")
			}
			t.Log(strings.Join(v, "; "))
		})
	}

	root, e := filepath.Abs("../..")
	if e != nil {
		t.Fatal(e)
	}
	var outside []string
	e = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if n := d.Name(); n == ".git" || n == "vendor" || n == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		if strings.HasSuffix(path, "_test.go") || filepath.Dir(rel) == filepath.Join("internal", "machines") || (!strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, ".sql")) {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if incarnationInsertPattern.Match(raw) {
			outside = append(outside, filepath.ToSlash(rel))
		}
		return nil
	})
	if e != nil {
		t.Fatal(e)
	}
	if fmt.Sprint(outside) != "[migrations/0014_machine_incarnations.sql]" {
		t.Fatal("machine incarnations inserted outside the pinned control-plane sites:", outside)
	}
}
