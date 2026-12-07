package operations

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// The OPS-12 design (docs/design/outbox-retention.md §1, F4–F9, F21) rests on
// a closed set of outbox readers: the event API, loadCommand, Claim/Ack (no
// production caller), publication cancel and the metrics snapshot. Nothing
// reads machine.runtime_observed rows, so an opt-in prune of them (O3) is
// safe. These guards fail when a new reader, a new non-insert statement, a
// production Claim/Ack caller or a schema object on outbox_events appears:
// update the design's facts (and O3's safety argument) before extending the
// lists below.

const guardRepoRoot = "../.."

// outboxStatement is one known non-insert SQL literal naming outbox_events.
// exact entries match a literal equal to contains, such as a bare table name.
type outboxStatement struct {
	file, contains, role string
	exact                bool
}

var knownOutboxStatements = []outboxStatement{
	{"internal/auth/operation_events.go", "event_type IN ('operation.requested','operation.transitioned')", "event history (F6): requested and transitioned rows only", false},
	{"internal/machines/delivery.go", "e.event_type='operation.requested' AND e.operation_revision=0", "command store (F7): the revision-0 requested row only", false},
	{"internal/machines/publication_cancel.go", "event_type='operation.requested' AND delivered_at IS NULL", "publication cancel (F5): sets delivered_at on the requested row", false},
	{"internal/machines/observability.go", "SELECT count(*),COALESCE(EXTRACT(EPOCH FROM clock_timestamp()-min(created_at)),0)::float8 FROM outbox_events WHERE delivered_at IS NULL", "pending gauge (F13): aggregate count only", false},
	{"internal/machines/observability.go", "pg_total_relation_size", "table-size gauges (O1): catalog only", false},
	{"internal/machines/observability.go", "outbox_events", "RetentionTables label value (O1)", true},
	{"internal/operations/store.go", "SELECT id FROM outbox_events WHERE delivered_at IS NULL AND available_at<=clock_timestamp()", "Claim (F4): tests only", false},
	{"internal/operations/store.go", "SELECT id FROM outbox_events WHERE id=$1 FOR UPDATE", "Ack (F4): tests only", false},
	{"internal/operations/store.go", "UPDATE outbox_events SET delivered_at=clock_timestamp(),lease_owner=NULL", "Ack (F4): tests only", false},
}

var outboxInsert = regexp.MustCompile(`^\s*INSERT INTO outbox_events\(`)

type goLiteral struct {
	file  string
	value string
	// call is the name of the function the literal is a direct argument of.
	call string
}

// productionGoLiterals returns every string literal in non-test Go files of
// the repository, outside testdata.
func productionGoLiterals(t *testing.T) []goLiteral {
	t.Helper()
	var out []goLiteral
	fset := token.NewFileSet()
	err := filepath.WalkDir(guardRepoRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if name := d.Name(); name == "testdata" || name == "vendor" || name == ".git" || name == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(guardRepoRoot, path)
		rel = filepath.ToSlash(rel)
		args := map[*ast.BasicLit]string{}
		ast.Inspect(file, func(n ast.Node) bool {
			if c, ok := n.(*ast.CallExpr); ok {
				name := ""
				switch f := c.Fun.(type) {
				case *ast.Ident:
					name = f.Name
				case *ast.SelectorExpr:
					name = f.Sel.Name
				}
				for _, a := range c.Args {
					if lit, ok := a.(*ast.BasicLit); ok {
						args[lit] = name
					}
				}
			}
			return true
		})
		// A constant concatenation is one literal, so splitting a table name
		// across "+" does not hide it.
		ast.Inspect(file, func(n ast.Node) bool {
			if b, ok := n.(*ast.BinaryExpr); ok && b.Op == token.ADD {
				if v, ok := foldStringConcat(t, rel, b); ok {
					out = append(out, goLiteral{rel, v, ""})
					return false
				}
			}
			lit, ok := n.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			v, err := strconv.Unquote(lit.Value)
			if err != nil {
				t.Fatalf("%s: %v", rel, err)
			}
			out = append(out, goLiteral{rel, v, args[lit]})
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(out) < 1000 {
		t.Fatalf("only %d literals found; is the repository root %s?", len(out), guardRepoRoot)
	}
	return out
}

// foldStringConcat returns the value of e when it is built only from string
// literals joined by "+".
func foldStringConcat(t *testing.T, rel string, e ast.Expr) (string, bool) {
	switch x := e.(type) {
	case *ast.ParenExpr:
		return foldStringConcat(t, rel, x.X)
	case *ast.BasicLit:
		if x.Kind != token.STRING {
			return "", false
		}
		v, err := strconv.Unquote(x.Value)
		if err != nil {
			t.Fatalf("%s: %v", rel, err)
		}
		return v, true
	case *ast.BinaryExpr:
		if x.Op != token.ADD {
			return "", false
		}
		l, ok := foldStringConcat(t, rel, x.X)
		if !ok {
			return "", false
		}
		r, ok := foldStringConcat(t, rel, x.Y)
		return l + r, ok
	}
	return "", false
}

// namesOutbox reports whether a literal names the table; PostgreSQL folds
// unquoted identifiers to lower case, so FROM OUTBOX_EVENTS is a reader too.
func namesOutbox(v string) bool {
	return strings.Contains(strings.ToLower(v), "outbox_events")
}

func TestOutboxStatementsAreTheKnownSet(t *testing.T) {
	matched := make([]int, len(knownOutboxStatements))
	inserts := 0
	for _, lit := range productionGoLiterals(t) {
		if !namesOutbox(lit.value) {
			continue
		}
		if outboxInsert.MatchString(lit.value) {
			inserts++
			continue
		}
		found := -1
		for i, k := range knownOutboxStatements {
			if k.file == lit.file && (k.exact && lit.value == k.contains || !k.exact && strings.Contains(lit.value, k.contains)) {
				if found >= 0 {
					t.Errorf("%s: statement matches two known entries: %q", lit.file, lit.value)
				}
				found = i
			}
		}
		if found < 0 {
			t.Errorf("%s: new outbox_events statement %q; review it against docs/design/outbox-retention.md F6-F9 (and O3's safety argument) and add it to knownOutboxStatements", lit.file, lit.value)
			continue
		}
		matched[found]++
	}
	for i, k := range knownOutboxStatements {
		if matched[i] != 1 {
			t.Errorf("known statement %s (%s) matched %d literals, want 1", k.file, k.role, matched[i])
		}
	}
	// Requested rows from the generic and every machine, snapshot and
	// publication admission, transitioned rows and observationEvent.
	if inserts < 10 {
		t.Errorf("only %d outbox inserts found; the scan is broken", inserts)
	}
}

// F9: no production code reads machine.runtime_observed rows. The type may
// appear only as the bare event type passed to observationEvent (the writer).
func TestRuntimeObservedRowsHaveNoReader(t *testing.T) {
	writers := 0
	for _, lit := range productionGoLiterals(t) {
		if !strings.Contains(strings.ToLower(lit.value), "runtime_observed") {
			continue
		}
		if lit.value == "machine.runtime_observed" && lit.call == "observationEvent" && strings.HasPrefix(lit.file, "internal/machines/") {
			writers++
			continue
		}
		t.Errorf("%s: %q names machine.runtime_observed outside the writer; a reader of runtime rows breaks the O3 prune (docs/design/outbox-retention.md F9, §4.3)", lit.file, lit.value)
	}
	if writers < 5 {
		t.Errorf("found %d runtime_observed writers, want at least 5 (observations, deletion, prelaunch, recovery, restore abort)", writers)
	}
}

// F4: Claim and Ack, the only general outbox lease and delivered_at setter,
// have no production caller. Method names are matched without type
// information, so an unrelated Claim or Ack method also fails here; rename it
// or exempt it explicitly.
func TestOutboxClaimAndAckHaveNoProductionCaller(t *testing.T) {
	fset := token.NewFileSet()
	var callers []string
	err := filepath.WalkDir(guardRepoRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if name := d.Name(); name == "testdata" || name == "vendor" || name == ".git" || name == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		ast.Inspect(file, func(n ast.Node) bool {
			if c, ok := n.(*ast.CallExpr); ok {
				if s, ok := c.Fun.(*ast.SelectorExpr); ok && (s.Sel.Name == "Claim" || s.Sel.Name == "Ack") {
					callers = append(callers, fset.Position(c.Pos()).String())
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(callers)
	for _, c := range callers {
		t.Errorf("%s: production call of Claim/Ack; a consumer is slice O5 and must also change the O3 predicate (docs/design/outbox-retention.md §3)", c)
	}
}

// F21 and F1: only the migrations that create and shape outbox_events name
// it, so no trigger, view, function or foreign key reads or fences its rows.
// Shell, Python and SQL outside migrations never name it either.
func TestOutboxSchemaAndScriptsHaveNoOtherReader(t *testing.T) {
	allowed := map[string]bool{
		"migrations/0001_operations.sql":            true,
		"migrations/0002_operation_transitions.sql": true,
		"migrations/0011_runtime_observations.sql":  true,
		// CKP-10 S2 widens the event_type CHECK for the tenant event
		// machine.checkpoint_damaged (revision > 0). It defines no trigger,
		// view, function or foreign key on outbox_events, and nothing reads
		// the new rows (F2, F9). A renumbered migration keeps this entry.
		"migrations/0094_checkpoint_damage_fence.sql": true,
		// Lab SSE proof fixture: inserts synthetic requested and transitioned
		// rows and reads lease columns to show the event stream never leases.
		// It reads no runtime row; scriptStatements pins its statements.
		"scripts/lab/operation_events_smoke.py": true,
	}
	// The only statements an allowed script may hold that name the table.
	scriptStatements := map[string][]string{
		"scripts/lab/operation_events_smoke.py": {
			"INSERT INTO outbox_events(id,operation_id,event_type,payload,lease_owner,lease_token,lease_until,delivered_at) VALUES('\" + event + \"','\" + operation + \"','operation.requested',",
			"INSERT INTO outbox_events(id,operation_id,event_type,operation_revision,payload) VALUES('\" + event + \"','\" + operation + \"','operation.transitioned',",
			"'delivered_at',delivered_at,'available_at',available_at)),'{}'::jsonb)::text FROM outbox_events\", True)",
		},
	}
	seen := map[string]bool{}
	err := filepath.WalkDir(guardRepoRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if name := d.Name(); name == "testdata" || name == "vendor" || name == ".git" || name == "node_modules" || name == "docs" {
				return filepath.SkipDir
			}
			return nil
		}
		ext := filepath.Ext(path)
		if ext != ".sql" && ext != ".sh" && ext != ".py" {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		text := strings.ToLower(string(data))
		if !strings.Contains(text, "outbox_events") {
			return nil
		}
		rel, _ := filepath.Rel(guardRepoRoot, path)
		rel = filepath.ToSlash(rel)
		seen[rel] = true
		if !allowed[rel] {
			t.Errorf("%s names outbox_events; a trigger, view, function or script reader changes docs/design/outbox-retention.md F9/F21", rel)
			return nil
		}
		if known, ok := scriptStatements[rel]; ok {
			if strings.Contains(text, "runtime_observed") {
				t.Errorf("%s names machine.runtime_observed; a reader of runtime rows breaks the O3 prune (docs/design/outbox-retention.md F9)", rel)
			}
			if n := strings.Count(text, "outbox_events"); n != len(known) {
				t.Errorf("%s names outbox_events %d times, want %d; review the new statement against docs/design/outbox-retention.md F9", rel, n, len(known))
			}
			for _, k := range known {
				if strings.Count(string(data), k) != 1 {
					t.Errorf("%s no longer holds exactly one %q; review the change against docs/design/outbox-retention.md F9", rel, k)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for f := range allowed {
		if !seen[f] {
			t.Errorf("%s no longer names outbox_events; the scan is broken", f)
		}
	}
}

// RetentionTables holds the bare table name, so a statement built from it
// with fmt.Sprintf would name outbox_events without a literal. It may only
// size the metrics (len) or bound the label (boundedEnum).
func TestRetentionTablesBuildNoStatement(t *testing.T) {
	fset := token.NewFileSet()
	err := filepath.WalkDir(guardRepoRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if name := d.Name(); name == "testdata" || name == "vendor" || name == ".git" || name == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		ok := map[*ast.Ident]bool{}
		ref := func(e ast.Expr) *ast.Ident {
			switch x := e.(type) {
			case *ast.Ident:
				return x
			case *ast.SelectorExpr:
				return x.Sel
			}
			return nil
		}
		ast.Inspect(file, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.ValueSpec:
				for _, id := range x.Names {
					ok[id] = true
				}
			case *ast.CallExpr:
				if f, isIdent := x.Fun.(*ast.Ident); isIdent && (f.Name == "len" || f.Name == "boundedEnum") {
					for _, a := range x.Args {
						if id := ref(a); id != nil {
							ok[id] = true
						}
					}
				}
			}
			return true
		})
		ast.Inspect(file, func(n ast.Node) bool {
			if id, isIdent := n.(*ast.Ident); isIdent && id.Name == "RetentionTables" && !ok[id] {
				t.Errorf("%s: RetentionTables used outside len or boundedEnum; a statement built from it is an outbox reader the literal guard cannot see", fset.Position(id.Pos()))
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
