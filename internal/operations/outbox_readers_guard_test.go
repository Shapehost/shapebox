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
// a closed set of outbox readers: the event API, loadCommand, teardown
// command checks, Claim/Ack (no production caller), publication cancel and
// the metrics snapshot. No reader relies on machine.runtime_observed
// rows, so an opt-in prune of them (O3) is safe. These guards fail when a
// new reader, a new non-insert statement, a production Claim/Ack caller
// or a schema object on outbox_events appears:
// update the design's facts (and O3's safety argument) before extending the
// lists below.

const guardRepoRoot = "../.."

// outboxStatement is one known non-insert SQL literal naming outbox_events.
// exact entries match a literal equal to contains, such as a bare table name.
type outboxStatement struct {
	file, contains, role string
	exact                bool
}

const runtimeAgePrebuild = "CREATE INDEX CONCURRENTLY outbox_runtime_age ON outbox_events(created_at) WHERE event_type = 'machine.runtime_observed';"

var knownOutboxStatements = []outboxStatement{
	{"internal/machines/checkpoint_damage_cleanup.go", `SELECT o.id FROM machine_checkpoints c
 JOIN operations o ON o.id=c.cleanup_operation_id AND o.project_id=c.project_id
 JOIN outbox_events e ON e.operation_id=o.id AND e.event_type='operation.requested' AND e.operation_revision=0
 JOIN nodes n ON n.id=c.node_id
 WHERE c.id=$1 AND c.source_operation_id=$2 AND c.suspend_operation_id=$3 AND o.id=$4
 AND o.action='machine.checkpoint.delete' AND o.status='pending' AND o.desired_state->>'machine_id'=c.machine_id
 AND e.payload=c.cleanup_command AND n.reported_generation=$5 AND c.resume_operation_id IS NULL
 AND NOT EXISTS(SELECT FROM checkpoint_resume_attempts a WHERE a.checkpoint_id=c.id)
 AND NOT EXISTS(SELECT FROM checkpoint_damage_fences f WHERE f.checkpoint_id=c.id)
 FOR UPDATE OF o`, "pending checkpoint delete command identity (F7)", true},
	{"migrations/upgrade_check.go", "outbox_events", "upgrade relation size from catalog only", true},
	{"migrations/upgrade_check.go", runtimeAgePrebuild, "0101 index advice only", true},
	{"internal/machines/teardown_assignment_read.go", `SELECT a.id,c.node_id,o.operation_id,d.operation_id
 FROM auth_users a, node_capacities c, outbox_events o, machine_deletions d LIMIT 0`, "assignment schema pin (F7a): reader locks with zero rows", true},
	{"internal/machines/teardown_assignment_read.go", `SELECT pg_catalog.count(*)=4
 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname::text=$1 AND c.relkind='r' AND c.relpersistence='p'
 AND c.relname IN ('auth_users','node_capacities','outbox_events','machine_deletions')
 AND c.oid=pg_catalog.to_regclass(pg_catalog.quote_ident(c.relname))`, "assignment schema pin (F7a): resolved table identities only", true},
	{"internal/machines/teardown_assignment_read.go", `SELECT pg_catalog.set_config('search_path',
 pg_catalog.quote_ident(n.nspname) || ', pg_temp', true)
 FROM pg_catalog.pg_namespace n
 WHERE n.nspname OPERATOR(pg_catalog.=) pg_catalog.current_schema()
 AND n.nspname::pg_catalog.text OPERATOR(pg_catalog.=) $1
 AND NOT pg_catalog.starts_with(n.nspname, 'pg_')
 AND (SELECT pg_catalog.count(*) FROM pg_catalog.pg_class c
 WHERE c.relnamespace OPERATOR(pg_catalog.=) n.oid AND c.relkind='r' AND c.relpersistence='p'
 AND c.relname IN ('auth_users','node_capacities','outbox_events','machine_deletions'))=4`, "assignment schema pin (F7a): catalog only", true},
	{"internal/machines/teardown_assignment_read.go", `SELECT false,operation_id,
 CASE WHEN octet_length(payload::text)<=65536 THEN payload::text END
 FROM outbox_events WHERE event_type='operation.requested' AND operation_revision=0 AND operation_id=ANY($1::text[])
 UNION ALL SELECT true,operation_id,
 CASE WHEN octet_length(runtime_receipt::text)<=65536 THEN runtime_receipt::text END
 FROM machine_deletions WHERE node_id=$3 AND completed_at IS NOT NULL AND operation_id=ANY($2::text[])`, "assignment command preimages (F7a): revision-0 requested rows only", true},
	{"internal/machines/teardown_inventory_schema.go", `
auth_users checkpoint_ordinary_resume_cleanups checkpoint_resume_attempts
checkpoint_resume_copy_releases checkpoint_resume_disposals disk_snapshots
machine_checkpoint_cold_recoveries machine_checkpoint_reservations
machine_checkpoints machine_command_receipts machine_deletions machine_incarnations
machine_reboot_collection_copy_releases machine_reboot_collections
machine_reboot_retirements machine_reservations machine_runtime_observations
machine_stops machines node_capacities node_qualification_anchors
node_qualifications nodes operations outbox_events publication_restore_references
snapshot_operations snapshot_publication_reservations snapshot_publication_tombstones
snapshot_reservations snapshot_restore_references snapshot_transfer_references`, "inventory schema pin (F7a): relation locks and catalog only", true},
	{"internal/machines/teardown_inventory_deletion.go", "e.event_type='operation.requested' AND e.operation_revision=0", "teardown start commands", false},
	{"internal/machines/teardown_inventory_restore.go", "e.event_type='operation.requested' AND e.operation_revision=0", "teardown fork commands", false},
	{"internal/machines/teardown_inventory_snapshot.go", "start.action=ev.payload->>'action' AND ev.event_type='operation.requested' AND ev.operation_revision=0", "teardown snapshot source commands", false},
	{"internal/machines/teardown_inventory_snapshot.go", "ev.event_type='operation.requested' AND ev.operation_revision=0 AND ev.payload=s.command", "teardown snapshot commands", false},
	{"internal/operations/outbox_retention.go", pruneRuntimeSQL, "runtime duplicate cleanup only (O3)", true},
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
	err := walkOutboxSource(guardRepoRoot, func(path string, d fs.DirEntry, err error) error {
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

// F9: the only uses are the writer and the O3 self-contained maintenance
// statement. No application reader may depend on the duplicates it removes.
func TestRuntimeObservedRowsHaveNoReader(t *testing.T) {
	writers := 0
	for _, lit := range productionGoLiterals(t) {
		if !strings.Contains(strings.ToLower(lit.value), "runtime_observed") {
			continue
		}
		if lit.file == "migrations/upgrade_check.go" && (lit.value == runtimeAgePrebuild || lit.value == " WHERE (event_type = 'machine.runtime_observed'::text)") {
			continue
		}
		if lit.file == "internal/operations/outbox_retention.go" && lit.value == pruneRuntimeSQL {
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
	err := walkOutboxSource(guardRepoRoot, func(path string, d fs.DirEntry, err error) error {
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
// Outside migrations, pin every script reference, including report metadata.
func TestOutboxSchemaAndScriptsHaveNoOtherReader(t *testing.T) {
	allowed := map[string]bool{
		"migrations/0001_operations.sql":            true,
		"migrations/0002_operation_transitions.sql": true,
		"migrations/0011_runtime_observations.sql":  true,
		// CKP-10 S2 widens the event_type CHECK for the tenant event
		// machine.checkpoint_damaged (revision > 0). It defines no trigger,
		// view, function or foreign key on outbox_events, and nothing reads
		// the new rows (F2, F9). A renumbered migration keeps this entry.
		"migrations/0096_checkpoint_damage_fence.sql": true,
		// OPS-12 O3 adds only an age index for superseded runtime rows.
		"migrations/0101_outbox_runtime_age.sql": true,
	}
	// Release-N compares catalog estimates in JSON. These literals issue no SQL.
	const ageTable = "[('outbox_events', 1_000_000)], ('outbox_runtime_age',)),"
	const ageFixture = "tables=[dict(name='outbox_events', estimated_rows=0, row_threshold=1_000_000, over_threshold=False)],"
	// The only statements an allowed script may hold that name the table.
	scriptStatements := map[string][]string{
		"scripts/lab/release_n_migrations.py":         {ageTable},
		"scripts/lab/release_n_lab02_install.py":      {ageTable},
		"scripts/lab/test_release_n_migrations.py":    {ageFixture},
		"scripts/lab/test_release_n_lab02_install.py": {ageFixture},
		// Lab SSE proof fixture: inserts synthetic requested and transitioned
		// rows and reads lease columns to show the event stream never leases.
		// It reads no runtime row; scriptStatements pins its statements.
		"scripts/lab/operation_events_smoke.py": {
			"INSERT INTO outbox_events(id,operation_id,event_type,payload,lease_owner,lease_token,lease_until,delivered_at) VALUES('\" + event + \"','\" + operation + \"','operation.requested',",
			"INSERT INTO outbox_events(id,operation_id,event_type,operation_revision,payload) VALUES('\" + event + \"','\" + operation + \"','operation.transitioned',",
			"'delivered_at',delivered_at,'available_at',available_at)),'{}'::jsonb)::text FROM outbox_events\", True)",
		},
	}
	for file := range scriptStatements {
		allowed[file] = true
	}
	seen := map[string]bool{}
	err := walkOutboxSource(guardRepoRoot, func(path string, d fs.DirEntry, err error) error {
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
	err := walkOutboxSource(guardRepoRoot, func(path string, d fs.DirEntry, err error) error {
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
