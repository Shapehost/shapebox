//go:build integration

package migrations

import (
	"strings"
	"testing"
)

func TestCheckpointRecoveryUpgradePreservesHistory(t *testing.T) {
	db, ctx := testDatabase(t)
	plan := migrationPlan()
	if err := apply(ctx, db, plan[:35]); err != nil {
		t.Fatal(err)
	}
	if err := Apply(ctx, db); err != nil {
		t.Fatal(err)
	}
	if err := Apply(ctx, db); err != nil {
		t.Fatal("replay", err)
	}
	if err := Verify(ctx, db); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM information_schema.columns WHERE table_schema=current_schema() AND table_name='machine_checkpoints' AND column_name IN ('recovery_probe','recovery_observation') AND is_nullable='YES'`).Scan(&count); err != nil || count != 2 {
		t.Fatal("nullable legacy columns", count, err)
	}
	var constraint string
	if err := db.QueryRowContext(ctx, `SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid='machines'::regclass AND conname='machines_observed_state_check'`).Scan(&constraint); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(constraint, "recovery_required") {
		t.Fatal("missing observed state")
	}
}
