//go:build integration

package migrations

import (
	"errors"
	"testing"
)

func TestUpgradePublicationRestoreHistoryFrom110(t *testing.T) {
	db, ctx := testDatabase(t)
	plan := migrationPlan()[:111]
	if plan[109].checksum != Version110SHA256 || plan[110].name != "publication_restore_history" {
		t.Fatal("wrong history migration identity")
	}
	if err := apply(ctx, db, plan[:110]); err != nil {
		t.Fatal(err)
	}
	report := func() SlowMigrationReport {
		t.Helper()
		r, err := upgradeCheck(ctx, db, plan, SlowMigrations())
		if err != nil || r.AppliedVersion != 110 || len(r.SlowMigrations) != 1 || r.SlowMigrations[0].Version != 111 || len(r.SlowMigrations[0].Indexes) != 1 {
			t.Fatalf("history preflight: %+v %v", r, err)
		}
		return r.SlowMigrations[0]
	}
	if got := report(); got.Indexes[0].State != "absent" || got.Tables[0].RowThreshold != 1_000_000 {
		t.Fatal(got)
	}
	for _, definition := range []string{
		"(created_at, project_id, operation_id)",
		"(project_id, created_at, operation_id) WHERE released_at IS NULL",
		"(project_id, created_at DESC, operation_id)",
	} {
		if _, err := db.ExecContext(ctx, "CREATE INDEX publication_restore_history ON publication_restore_references"+definition); err != nil {
			t.Fatal(err)
		}
		if got := report(); got.Indexes[0].State != "invalid_or_differs" || len(got.Statements) != 0 || !got.PrebuildRecommended {
			t.Fatal("unsafe repair advice", got)
		}
		if err := apply(ctx, db, plan); sqlState(err) != "42P07" || ledgerCount(t, ctx, db) != 110 {
			t.Fatal("conflict changed ledger", err)
		}
		if _, err := db.ExecContext(ctx, "DROP INDEX publication_restore_history"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.ExecContext(ctx, "CREATE INDEX CONCURRENTLY publication_restore_history ON publication_restore_references(project_id, created_at, operation_id)"); err != nil {
		t.Fatal(err)
	}
	if got := report(); got.Indexes[0].State != "prebuilt" || got.PrebuildRecommended {
		t.Fatal(got)
	}
	oid := func() int64 {
		t.Helper()
		var id int64
		if err := db.QueryRowContext(ctx, "SELECT 'publication_restore_history'::regclass::oid").Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	before := oid()
	for range 2 {
		if err := apply(ctx, db, plan); err != nil || oid() != before || ledgerCount(t, ctx, db) != 111 {
			t.Fatal("prebuilt index changed", err)
		}
	}
	if err := apply(ctx, db, plan[:110]); !errors.Is(err, ErrUnknownVersion) {
		t.Fatal("older binary accepted newer ledger", err)
	}
}
