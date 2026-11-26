package hostruntime

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// checkpointOwnerSource is a non-test module source that names the checkpoint
// owner-lock capability.
type checkpointOwnerSource struct {
	path string
	raw  []byte
}

// ownerStoreSites pins the only production code that may mint a mutable
// checkpoint store. The capability chain (CKP-16) is: a mutation compiles only
// on *checkpoint.Store; checkpoint.Open needs a checkpoint.OwnerLock that the
// kernel proves is the exclusive flock held on the store's parent (re-proved
// on every mutation); the only handle passed is the manager's m.lock for its
// own m.p.Workspace; and TestOwnerLocksApplyRebootRecoveryFence keeps every
// flock on a workspace behind persistentProfileLock, which applies the reboot
// recovery fence.
var ownerStoreSites = map[string]string{
	"checkpoint.Open":           "internal/hostruntime/checkpoint_owner_store.go:openOwnedCheckpointStore",
	"checkpoint.ProveOwnerLock": "internal/hostruntime/checkpoint_owner_store.go:openOwnedCheckpointStore",
	"openOwnedCheckpointStore":  "internal/hostruntime/checkpoint_owner_store.go:PersistentManager.openOwnedCheckpointStore",
	// The manager method itself may be called by any manager code: it passes
	// only that manager's own lock and workspace. Pinned here so a rename
	// makes the guard stale instead of silently empty.
	"openOwnedCheckpointStore()": "",
}

// ownerStoreArgs pins the exact arguments of the free helper call.
var ownerStoreArgs = []string{"m.lock", "m.p.Workspace"}

func checkpointOwnerSources(t *testing.T) []checkpointOwnerSource {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatal("module root not found", err)
	}
	var out []checkpointOwnerSource
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if name := d.Name(); path != root && (strings.HasPrefix(name, ".") || name == "vendor" || name == "testdata") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		out = append(out, checkpointOwnerSource{path: filepath.ToSlash(rel), raw: raw})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// scanCheckpointOwnerSources reports every way production code could reach a
// mutable checkpoint store other than the pinned owner-lock path, and the
// pinned sites it saw.
func scanCheckpointOwnerSources(t *testing.T, sources []checkpointOwnerSource) (violations []string, seen map[string]bool) {
	t.Helper()
	seen = map[string]bool{}
	for _, src := range sources {
		inCheckpoint := strings.HasPrefix(src.path, "internal/checkpoint/")
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, src.path, src.raw, 0)
		if err != nil {
			t.Fatal(err)
		}
		text := func(n ast.Node) string {
			return string(src.raw[fset.Position(n.Pos()).Offset:fset.Position(n.End()).Offset])
		}
		report := func(n ast.Node, where, msg string) {
			violations = append(violations, fset.Position(n.Pos()).String()+": "+where+" "+msg)
		}
		for _, decl := range file.Decls {
			where := src.path + ":<package>"
			// named holds identifiers that are a call's callee, a selector's
			// field or a declaration's own name; any other use of the free
			// helper's name is a function value that escapes the argument pin.
			named := map[*ast.Ident]bool{}
			if fn, ok := decl.(*ast.FuncDecl); ok {
				where = src.path + ":" + funcName(fn)
				named[fn.Name] = true
			}
			ast.Inspect(decl, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.CompositeLit:
					if sel, ok := x.Type.(*ast.SelectorExpr); ok {
						if id, ok := sel.X.(*ast.Ident); ok && id.Name == "checkpoint" && sel.Sel.Name == "Store" {
							report(x, where, "constructs a checkpoint.Store literal; mutable checkpoint stores come only from openOwnedCheckpointStore")
						}
					}
				case *ast.SelectorExpr:
					named[x.Sel] = true
					if id, ok := x.X.(*ast.Ident); ok && id.Name == "checkpoint" && (x.Sel.Name == "Open" || x.Sel.Name == "ProveOwnerLock") {
						name := "checkpoint." + x.Sel.Name
						if ownerStoreSites[name] != where {
							report(x, where, "uses "+name+"; mutable checkpoint stores come only from openOwnedCheckpointStore")
						}
						seen[name] = true
					}
					if x.Sel.Name == "openOwnedCheckpointStore" {
						seen["openOwnedCheckpointStore()"] = true
					}
				case *ast.CallExpr:
					if id, ok := x.Fun.(*ast.Ident); ok {
						named[id] = true
					}
					if id, ok := x.Fun.(*ast.Ident); ok && id.Name == "openOwnedCheckpointStore" {
						seen["openOwnedCheckpointStore"] = true
						args := []string{}
						for _, a := range x.Args {
							args = append(args, text(a))
						}
						if ownerStoreSites["openOwnedCheckpointStore"] != where || strings.Join(args, ",") != strings.Join(ownerStoreArgs, ",") {
							report(x, where, "calls "+text(x)+"; only the manager method may pass its own owner lock and workspace")
						}
					}
				case *ast.Ident:
					if x.Name == "openOwnedCheckpointStore" && !named[x] {
						report(x, where, "uses openOwnedCheckpointStore as a value; only the manager method may call it")
					}
					// Inside the checkpoint package, the test-only bypass is
					// set by package tests and never by production code.
					if inCheckpoint && x.Name == "ownerLockTestMode" {
						if _, isGen := decl.(*ast.GenDecl); !isGen && !strings.HasSuffix(where, ":OwnerLock.verify") {
							report(x, where, "uses ownerLockTestMode outside the verifier")
						}
					}
				case *ast.KeyValueExpr:
					if inCheckpoint && text(x.Key) == "unchecked" {
						report(x, where, "constructs an unchecked OwnerLock in production code")
					}
				case *ast.AssignStmt:
					if inCheckpoint {
						for _, l := range x.Lhs {
							if strings.HasSuffix(text(l), ".unchecked") {
								report(x, where, "sets OwnerLock.unchecked in production code")
							}
						}
					}
				}
				return true
			})
		}
	}
	sort.Strings(violations)
	return violations, seen
}

// TestCheckpointStoreOwnerLockSources keeps the CKP-16 capability chain closed
// in production sources.
func TestCheckpointStoreOwnerLockSources(t *testing.T) {
	violations, seen := scanCheckpointOwnerSources(t, checkpointOwnerSources(t))
	for _, v := range violations {
		t.Error(v)
	}
	for name := range ownerStoreSites {
		if !seen[name] {
			t.Errorf("pinned owner-store site %s not found; guard is stale", name)
		}
	}
}

// TestCheckpointStoreOwnerLockGuardRejectsBypasses adds deliberate bypasses to
// the real sources and requires the guard to name each one.
func TestCheckpointStoreOwnerLockGuardRejectsBypasses(t *testing.T) {
	base := checkpointOwnerSources(t)
	if v, _ := scanCheckpointOwnerSources(t, base); len(v) != 0 {
		t.Fatalf("baseline not clean: %v", v)
	}
	hostruntime := map[string]string{
		"direct open with a proven token": `func (m *PersistentManager) directStore() (*checkpoint.Store, error) {
	owner, e := checkpoint.ProveOwnerLock(m.lock)
	if e != nil {
		return nil, e
	}
	return checkpoint.Open(filepath.Join(m.p.Workspace, "checkpoint-artifacts"), owner)
}`,
		"token from a fleet lock": `func (f *PersistentFleet) fleetStore(dir string) (*checkpoint.Store, error) {
	lock, e := persistentLock(f.dir)
	if e != nil {
		return nil, e
	}
	return openOwnedCheckpointStore(lock, dir)
}`,
		"helper with another manager's lock": `func (m *PersistentManager) borrowedStore(other *PersistentManager) (*checkpoint.Store, error) {
	return openOwnedCheckpointStore(other.lock, m.p.Workspace)
}`,
		"helper on a foreign workspace": `func (m *PersistentManager) foreignStore(workspace string) (*checkpoint.Store, error) {
	return openOwnedCheckpointStore(m.lock, workspace)
}`,
		"open as a value": `var opener = checkpoint.Open`,
		"helper as a value": `func (f *PersistentFleet) aliasStore(dir string) (*checkpoint.Store, error) {
	open := openOwnedCheckpointStore
	lock, e := persistentLock(f.dir)
	if e != nil {
		return nil, e
	}
	return open(lock, dir)
}`,
		"store literal": `func (m *PersistentManager) literalStore() (*checkpoint.Store, error) {
	r, e := checkpoint.OpenReader(filepath.Join(m.p.Workspace, "checkpoint-artifacts"))
	if e != nil {
		return nil, e
	}
	return &checkpoint.Store{Reader: r}, nil
}`,
	}
	checkpointPkg := map[string]string{
		"production unchecked token": `func forge() OwnerLock { return OwnerLock{unchecked: true} }`,
		"production test mode":       `func enable() { ownerLockTestMode = true }`,
		"production unchecked field": `func forgeField(l *OwnerLock) { l.unchecked = true }`,
	}
	run := func(name, path, body string) {
		t.Run(name, func(t *testing.T) {
			src := checkpointOwnerSource{path: path, raw: []byte(body)}
			violations, _ := scanCheckpointOwnerSources(t, append(append([]checkpointOwnerSource{}, base...), src))
			found := false
			for _, v := range violations {
				if strings.Contains(v, path) {
					found = true
				}
			}
			if !found {
				t.Fatalf("guard missed %s: %v", name, violations)
			}
		})
	}
	for name, body := range hostruntime {
		run(name, "internal/hostruntime/zz_owner_store_fixture.go", "package hostruntime\n\n"+body+"\n")
	}
	for name, body := range checkpointPkg {
		run(name, "internal/checkpoint/zz_owner_lock_fixture.go", "package checkpoint\n\n"+body+"\n")
	}
	// A manager opening its own store through the pinned method is accepted.
	ok := checkpointOwnerSource{path: "internal/hostruntime/zz_owner_store_ok.go", raw: []byte(`package hostruntime

func (m *PersistentManager) ownedFixture() error {
	store, e := m.openOwnedCheckpointStore()
	if e != nil {
		return e
	}
	return store.Close()
}
`)}
	if v, _ := scanCheckpointOwnerSources(t, append(append([]checkpointOwnerSource{}, base...), ok)); len(v) != 0 {
		t.Fatalf("pinned path rejected: %v", v)
	}
}
