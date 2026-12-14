//go:build integration

package migrations

import (
	"slices"
	"strings"
	"testing"
)

func TestUpgradeOutboxRuntimeAgeFrom100(t *testing.T) {
	db, ctx := testDatabase(t)
	plan := migrationPlan()
	if len(plan) < 101 || plan[99].checksum != Version100SHA256 || plan[100].version != 101 || plan[100].name != "outbox_runtime_age" {
		t.Fatal("runtime age migration identity")
	}
	if err := apply(ctx, db, plan[:100]); err != nil {
		t.Fatal(err)
	}
	fillOperations(t, ctx, db, 1)
	if _, err := db.ExecContext(ctx, `INSERT INTO outbox_events(id,operation_id,event_type,operation_revision,payload)
 VALUES ('old-request','op-1','operation.requested',0,'{}'),
 ('old-runtime','op-1','machine.runtime_observed',1,'{}');
 ANALYZE outbox_events`); err != nil {
		t.Fatal(err)
	}

	// Lower only the advisory threshold. The build scans all rows even
	// though just one row in the fixture matches the partial predicate.
	slow := SlowMigrations()
	slow[1].Tables[0].RowThreshold = 1
	r, err := upgradeCheck(ctx, db, plan[:101], slow)
	if err != nil || len(r.SlowMigrations) != 1 || !r.PrebuildRecommended {
		t.Fatalf("prebuild advice: %+v %v", r.SlowMigrations, err)
	}
	s := r.SlowMigrations[0]
	if s.Version != 101 || !s.Tables[0].OverThreshold || s.Indexes[0].State != "absent" || len(s.Statements) != 1 {
		t.Fatalf("absent: %+v", s)
	}
	build := s.Statements[0]
	const drop = "DROP INDEX CONCURRENTLY outbox_runtime_age;"
	for _, tc := range []struct{ name, ddl string }{
		{"missing predicate", "CREATE INDEX outbox_runtime_age ON outbox_events(created_at)"},
		{"wrong event", "CREATE INDEX outbox_runtime_age ON outbox_events(created_at) WHERE event_type = 'operation.requested'"},
		{"wrong key", "CREATE INDEX outbox_runtime_age ON outbox_events(available_at) WHERE event_type = 'machine.runtime_observed'"},
		{"other table unique index", "CREATE UNIQUE INDEX outbox_runtime_age ON operations(action)"},
		{"unique runtime index", "CREATE UNIQUE INDEX outbox_runtime_age ON outbox_events(created_at) WHERE event_type = 'machine.runtime_observed'"},
		{"non-index", "CREATE TABLE outbox_runtime_age (id int)"},
		{"interrupted build", build},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := db.ExecContext(ctx, tc.ddl); err != nil {
				t.Fatal(err)
			}
			cleanup := drop
			if tc.name == "non-index" {
				cleanup = "DROP TABLE outbox_runtime_age"
			}
			t.Cleanup(func() {
				if _, err := db.ExecContext(ctx, cleanup); err != nil {
					t.Fatal(err)
				}
			})
			if tc.ddl == build {
				// As for 0080, simulate a concurrent build left invalid.
				if _, err := db.ExecContext(ctx, `UPDATE pg_index SET indisvalid=false WHERE indexrelid='outbox_runtime_age'::regclass`); err != nil {
					t.Fatal(err)
				}
			}
			r, err := UpgradeCheck(ctx, db)
			if err != nil || !r.PrebuildRecommended || len(r.SlowMigrations) == 0 {
				t.Fatalf("missing repair advice: %+v %v", r.SlowMigrations, err)
			}
			s := r.SlowMigrations[0]
			if s.Indexes[0].State != "invalid_or_differs" || !s.PrebuildRecommended || !strings.Contains(s.Advice, "42P07") {
				t.Fatalf("missing refusal: %+v", s)
			}
			if tc.ddl == build {
				if !slices.Equal(s.Statements, []string{drop, build}) || !strings.Contains(s.Advice, "no build") {
					t.Fatalf("interrupted build advice: %+v", s)
				}
			} else if len(s.Statements) != 0 || !strings.Contains(s.Advice, "manual review") {
				t.Fatalf("unsafe repair advice: %+v", s)
			}
			if err := apply(ctx, db, plan[:101]); sqlState(err) != "42P07" || ledgerCount(t, ctx, db) != 100 {
				t.Fatalf("expected refusal with unchanged ledger: %v", err)
			}
		})
	}
	if _, err := db.ExecContext(ctx, build); err != nil {
		t.Fatal(err)
	}
	r, err = upgradeCheck(ctx, db, plan[:101], slow)
	if err != nil || r.PrebuildRecommended || len(r.SlowMigrations) != 1 || r.SlowMigrations[0].Indexes[0].State != "prebuilt" {
		t.Fatalf("valid prebuild: %+v %v", r.SlowMigrations, err)
	}
	var oid int64
	if err := db.QueryRowContext(ctx, `SELECT 'outbox_runtime_age'::regclass::oid`).Scan(&oid); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := apply(ctx, db, plan[:101]); err != nil {
			t.Fatal(err)
		}
		var preserved bool
		if err := db.QueryRowContext(ctx, `SELECT 'outbox_runtime_age'::regclass::oid=$1 AND
 (SELECT count(*) FROM outbox_events WHERE id IN ('old-runtime','old-request'))=2`, oid).Scan(&preserved); err != nil || !preserved || ledgerCount(t, ctx, db) != 101 {
			t.Fatalf("upgrade changed prebuild or events: %v", err)
		}
	}
}
