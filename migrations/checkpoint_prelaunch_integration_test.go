//go:build integration

package migrations

import "testing"

func TestCheckpointPrelaunchUpgrade(t *testing.T) {
	db, ctx := testDatabase(t)
	if e := apply(ctx, db, migrationPlan()[:36]); e != nil {
		t.Fatal(e)
	}
	if e := Apply(ctx, db); e != nil {
		t.Fatal(e)
	}
	if e := Apply(ctx, db); e != nil {
		t.Fatal(e)
	}
	if e := Verify(ctx, db); e != nil {
		t.Fatal(e)
	}
	var count int
	if e := db.QueryRowContext(ctx, `SELECT count(*) FROM information_schema.columns WHERE table_schema=current_schema() AND table_name='machine_checkpoints' AND column_name IN ('refusal_probe','refusal_observation','abort_command','abort_receipt') AND is_nullable='YES'`).Scan(&count); e != nil || count != 4 {
		t.Fatal(count, e)
	}
}
