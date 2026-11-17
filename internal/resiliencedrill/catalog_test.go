package resiliencedrill

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var drillID = regexp.MustCompile(`^m7-[a-z0-9]+(-[a-z0-9]+)*$`)

func TestCatalogIsCompleteAndWellFormed(t *testing.T) {
	drills := Catalog()
	if len(drills) != 8 {
		t.Fatalf("expected 8 M7-02 drills, got %d", len(drills))
	}
	// The M7-02 task names these faults; each must have a drill.
	for _, want := range []string{"m7-host-power-loss", "m7-network-partition", "m7-database-outage", "m7-object-store-outage", "m7-node-certificate-rotation", "m7-execution-key-rotation", "m7-node-drain", "m7-upgrade-suspended-checkpoints"} {
		if _, ok := Lookup(want); !ok {
			t.Fatal("missing drill", want)
		}
	}
	seen := map[string]bool{}
	for _, d := range drills {
		if !drillID.MatchString(d.ID) || seen[d.ID] {
			t.Fatal("bad or duplicate drill id", d.ID)
		}
		seen[d.ID] = true
		for name, list := range map[string][]string{"plan sections": d.PlanSections, "preconditions": d.Preconditions, "fault": d.Fault, "expected": d.ExpectedSafe, "cleanup": d.Cleanup, "lab gaps": d.LabGaps} {
			if len(list) == 0 {
				t.Fatal(d.ID, "has no", name)
			}
			for _, s := range list {
				if strings.TrimSpace(s) == "" {
					t.Fatal(d.ID, "blank", name)
				}
			}
		}
		if d.Title == "" || d.LabStatus != LabPending || len(d.LocalCoverage) == 0 {
			t.Fatal(d.ID, "incomplete")
		}
		keys := map[string]bool{}
		for _, e := range d.RequiredEvidence() {
			if e.Key == "" || e.Description == "" || keys[e.Key] {
				t.Fatal(d.ID, "bad or duplicate evidence key", e.Key)
			}
			keys[e.Key] = true
		}
		if len(d.Evidence) == 0 {
			t.Fatal(d.ID, "no drill-specific evidence")
		}
	}
	// Catalog returns independent copies.
	a := Catalog()
	a[0].Preconditions[0] = "mutated"
	if Catalog()[0].Preconditions[0] == "mutated" {
		t.Fatal("catalog shares mutable state")
	}
}

// Every referenced local test must exist, and its integration flag must match
// the file's build tag, so the catalog cannot silently overstate coverage.
func TestCatalogLocalCoverageReferencesRealTests(t *testing.T) {
	root := filepath.Join("..", "..")
	type found struct{ integration bool }
	cache := map[string]map[string]found{}
	index := func(pkg string) map[string]found {
		if m, ok := cache[pkg]; ok {
			return m
		}
		m := map[string]found{}
		files, e := filepath.Glob(filepath.Join(root, pkg, "*_test.go"))
		if e != nil || len(files) == 0 {
			t.Fatal("no tests in", pkg, e)
		}
		fset := token.NewFileSet()
		for _, file := range files {
			src, e := os.ReadFile(file)
			if e != nil {
				t.Fatal(e)
			}
			f, e := parser.ParseFile(fset, file, src, parser.ParseComments)
			if e != nil {
				t.Fatal(e)
			}
			integration := strings.HasPrefix(strings.TrimSpace(string(src)), "//go:build integration")
			for _, decl := range f.Decls {
				if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv == nil && strings.HasPrefix(fn.Name.Name, "Test") {
					m[fn.Name.Name] = found{integration}
				}
			}
		}
		cache[pkg] = m
		return m
	}
	for _, d := range Catalog() {
		for _, ref := range d.LocalCoverage {
			got, ok := index(ref.Package)[ref.Name]
			if !ok {
				t.Errorf("%s references missing test %s.%s", d.ID, ref.Package, ref.Name)
				continue
			}
			if got.integration != ref.Integration {
				t.Errorf("%s: %s.%s integration=%v, catalog says %v", d.ID, ref.Package, ref.Name, got.integration, ref.Integration)
			}
		}
	}
}

func TestRunbookDocumentsEveryDrill(t *testing.T) {
	raw, e := os.ReadFile(filepath.Join("..", "..", "docs", "runbooks", "resilience-drills.md"))
	if e != nil {
		t.Fatal(e)
	}
	doc := string(raw)
	for _, d := range Catalog() {
		if !strings.Contains(doc, "`"+d.ID+"`") {
			t.Error("runbook does not document", d.ID)
		}
		for _, ref := range d.LocalCoverage {
			if !strings.Contains(doc, ref.Name) {
				t.Errorf("runbook omits %s coverage %s", d.ID, ref.Name)
			}
		}
	}
}
