//go:build integration

package migrations

import (
	"errors"
	"testing"
)

func TestUpgradeCheckpointDamageAuthorizationFrom114(t *testing.T) {
	db, ctx := testDatabase(t)
	plan := migrationPlan()[:115]
	if plan[113].checksum != Version114SHA256 || plan[114].name != "checkpoint_damage_authorization" {
		t.Fatal("migration identity")
	}
	if err := apply(ctx, db, plan[:114]); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := apply(ctx, db, plan); err != nil {
			t.Fatal(err)
		}
		var columns, guards int
		if err := db.QueryRowContext(ctx, `SELECT count(*) FROM information_schema.columns WHERE table_schema=current_schema() AND table_name='checkpoint_damage_fences' AND column_name='recovery_authorized_at' AND data_type='timestamp with time zone' AND is_nullable='YES' AND column_default IS NULL`).Scan(&columns); err != nil || columns != 1 {
			t.Fatal("legacy authorization", columns, err)
		}
		if err := db.QueryRowContext(ctx, `SELECT count(*) FROM pg_trigger WHERE tgrelid='checkpoint_damage_fences'::regclass AND tgenabled='O' AND tgname IN ('checkpoint_damage_fence_immutable','checkpoint_damage_fence_truncate','reboot_fence_checkpoint_damage_fences','checkpoint_damage_recovery_requires_fence')`).Scan(&guards); err != nil || guards != 4 {
			t.Fatal("damage fence guards", guards, err)
		}
	}
	if err := apply(ctx, db, plan[:114]); !errors.Is(err, ErrUnknownVersion) {
		t.Fatal("downgrade", err)
	}
}
