//go:build integration

package migrations

import "testing"

// Upgrade preserves the canonical 46/47 migration identities and does not
// manufacture a retirement, authorization or resource release.
func TestCheckpointResumeAttemptsUpgrade(t *testing.T) {
	db, ctx := testDatabase(t)
	if e := apply(ctx, db, migrationPlan()[:46]); e != nil {
		t.Fatal(e)
	}
	var old string
	if e := db.QueryRowContext(ctx, `SELECT string_agg(version::text||':'||sha256,',' ORDER BY version) FROM schema_migrations`).Scan(&old); e != nil {
		t.Fatal(e)
	}
	if e := apply(ctx, db, migrationPlan()[:47]); e != nil {
		t.Fatal(e)
	}
	var canonical string
	if e := db.QueryRowContext(ctx, `SELECT sha256 FROM schema_migrations WHERE version=47`).Scan(&canonical); e != nil || canonical != "89de3131b526161bf1534aa91101881038eade5e0f0aa917ade177ba6f50d060" {
		t.Fatal("canonical migration47 changed", e)
	}
	for i := 0; i < 2; i++ {
		if e := Apply(ctx, db); e != nil {
			t.Fatal(e)
		}
		if e := Verify(ctx, db); e != nil {
			t.Fatal(e)
		}
		var after string
		if e := db.QueryRowContext(ctx, `SELECT string_agg(version::text||':'||sha256,',' ORDER BY version) FROM schema_migrations WHERE version<=46`).Scan(&after); e != nil || after != old {
			t.Fatal("historical checksums changed", e)
		}
	}
	for _, table := range []string{"checkpoint_resume_attempts", "checkpoint_resume_retirements", "checkpoint_resume_retirement_executions"} {
		var count int
		if e := db.QueryRowContext(ctx, `SELECT count(*) FROM `+table).Scan(&count); e != nil || count != 0 {
			t.Fatal("fabricated recovery", table, e)
		}
	}
}
