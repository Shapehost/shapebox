//go:build integration

package migrations

import (
	"errors"
	"testing"
)

func TestUpgradeCheckpointDamageResultFrom115(t *testing.T) {
	db, ctx := testDatabase(t)
	plan := migrationPlan()[:116]
	if plan[114].checksum != Version115SHA256 || plan[115].name != "checkpoint_damage_result" {
		t.Fatal("migration identity")
	}
	if err := apply(ctx, db, plan[:115]); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := apply(ctx, db, plan); err != nil {
			t.Fatal(err)
		}
		var columns, guards int
		if err := db.QueryRowContext(ctx, `SELECT count(*) FROM information_schema.columns WHERE table_schema=current_schema() AND table_name='checkpoint_damage_fences' AND ((column_name='recovery_recorded_at' AND data_type='timestamp with time zone') OR (column_name='recovery_result' AND data_type='jsonb')) AND is_nullable='YES' AND column_default IS NULL`).Scan(&columns); err != nil || columns != 2 {
			t.Fatal("legacy results", columns, err)
		}
		if err := db.QueryRowContext(ctx, `SELECT count(*) FROM pg_trigger WHERE tgrelid='checkpoint_damage_fences'::regclass AND tgenabled='O' AND tgname IN ('checkpoint_damage_fence_immutable','checkpoint_damage_fence_truncate','reboot_fence_checkpoint_damage_fences','checkpoint_damage_recovery_requires_fence')`).Scan(&guards); err != nil || guards != 4 {
			t.Fatal("damage fence guards", guards, err)
		}
	}
	if err := apply(ctx, db, plan[:115]); !errors.Is(err, ErrUnknownVersion) {
		t.Fatal("downgrade", err)
	}
}
