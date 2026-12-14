package machines

import (
	"go/ast"
	"os"
	"regexp"
	"slices"
	"testing"
)

// Check the narrow single-column lookup used before the machine lock in
// §5.1. A new match needs review even if it takes its own lock. Joined,
// computed or dynamic projections still need manual review.
func transferPlacementReaders(files []guardSource) []string {
	query := regexp.MustCompile(`(?i)\bselect\s+(?:"?\w+"?\s*\.\s*)?"?node_id"?\s+from\s+(?:"?\w+"?\s*\.\s*)?"?machines\b`)
	var readers []string
	for _, f := range files {
		for _, decl := range f.file.Decls {
			name := "package"
			if fn, ok := decl.(*ast.FuncDecl); ok {
				name = fn.Name.Name
			}
			ast.Inspect(decl, func(n ast.Node) bool {
				if lit, ok := n.(*ast.BasicLit); ok {
					for range query.FindAllString(guardString(lit), -1) {
						readers = append(readers, f.name+"."+name)
					}
				}
				return true
			})
		}
	}
	slices.Sort(readers)
	return readers
}

func TestTransferPlacementReaders(t *testing.T) {
	doc, err := os.ReadFile("../../docs/design/m5-06-durable-suspend-fenced-recovery.md")
	if err != nil {
		t.Fatal(err)
	}
	site := regexp.MustCompile("(?m)^- `internal/machines/([a-z0-9_]+[.]go)` in `(\\w+)`$")
	var want []string
	for _, m := range site.FindAllStringSubmatch(string(doc), -1) {
		want = append(want, m[1]+"."+m[2])
	}
	slices.Sort(want)
	got := transferPlacementReaders(parseGuardSources(t, readGuardSources(t)))
	if len(want) == 0 || !slices.Equal(got, want) {
		t.Fatalf("review §5.1 placement reads and PostgreSQL matrix: got %v, documented %v", got, want)
	}
	extra := parseGuardSources(t, map[string]string{"extra.go": `package machines
 func retry(){ _ = "select m.node_id\nFROM public.machines m WHERE m.id=$1" }`})
	if got := transferPlacementReaders(extra); !slices.Equal(got, []string{"extra.go.retry"}) {
		t.Fatalf("missed additional reader: %v", got)
	}
}
