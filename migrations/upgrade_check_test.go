package migrations

import (
	"os"
	"strings"
	"testing"
)

// The preflight prints these statements to operators, so they must be exactly
// the ones in the upgrade runbook, and each must build the index the
// migration itself would accept.
func TestSlowMigrationRegistry(t *testing.T) {
	doc, err := os.ReadFile("../docs/operator/upgrade.md")
	if err != nil {
		t.Fatal(err)
	}
	plan := migrationPlan()
	for _, s := range SlowMigrations() {
		if s.Version < 1 || s.Version > int64(len(plan)) || len(s.Tables) == 0 || len(s.Indexes) == 0 {
			t.Fatalf("invalid slow migration %d", s.Version)
		}
		m := plan[s.Version-1]
		for _, tab := range s.Tables {
			if tab.RowThreshold <= 0 {
				t.Fatalf("%s: threshold %d", tab.Name, tab.RowThreshold)
			}
		}
		for _, ix := range s.Indexes {
			want := "CREATE INDEX CONCURRENTLY " + ix.Name + " ON " + ix.Table + "(" + ix.Columns + ")"
			if s.Version == 101 {
				want += " WHERE event_type = 'machine.runtime_observed'"
			}
			want += ";"
			if ix.Statement != want {
				t.Fatalf("statement %q, want %q", ix.Statement, want)
			}
			if !strings.Contains(string(doc), "\n"+ix.Statement+"\n") {
				t.Fatalf("upgrade.md lacks %q", ix.Statement)
			}
			if !strings.Contains(m.sql, strings.Replace(ix.Statement, "CONCURRENTLY", "IF NOT EXISTS", 1)) {
				t.Fatalf("migration %d does not build %s as registered", s.Version, ix.Name)
			}
			if ix.Predicate != "" {
				if !strings.Contains(m.sql, strings.ReplaceAll(ix.Predicate, "'", "''")) {
					t.Fatalf("migration %d does not check the predicate for %s", s.Version, ix.Name)
				}
			} else if !strings.Contains(m.sql, "('"+ix.Name+"', '"+ix.Table+"', '"+ix.Columns+"')") {
				t.Fatalf("migration %d does not check %s as registered", s.Version, ix.Name)
			}
		}
	}
	registry := SlowMigrations()
	if len(registry) < 2 || registry[1].Version != 101 || registry[1].Tables[0] != (SlowTable{"outbox_events", 1_000_000}) || registry[1].Indexes[0].Name != "outbox_runtime_age" {
		t.Fatalf("0101 registration %+v", registry)
	}
	s := registry[0]
	if s.Version != operationScanIndexesVersionUnit || s.Tables[1].Name != "operation_transitions" || s.Tables[1].RowThreshold != 10_000_000 || s.Tables[0].RowThreshold != 2_000_000 {
		t.Fatalf("0080 registration %+v", s)
	}
}

const operationScanIndexesVersionUnit = 80
