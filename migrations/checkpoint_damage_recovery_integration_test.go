//go:build integration

package migrations

import (
	"errors"
	"testing"
)

func TestUpgradeCheckpointDamageRecoveryFrom113(t *testing.T) {
	db, ctx := testDatabase(t)
	plan := migrationPlan()[:114]
	if plan[112].checksum != Version113SHA256 || plan[113].name != "checkpoint_damage_recovery" {
		t.Fatal("migration identity")
	}
	if err := apply(ctx, db, plan[:113]); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := apply(ctx, db, plan); err != nil {
			t.Fatal(err)
		}
		var columns, guards int
		if err := db.QueryRowContext(ctx, `SELECT count(*) FROM information_schema.columns WHERE table_schema=current_schema() AND table_name='checkpoint_damage_fences' AND column_name IN ('recovery_operation_id','recovery_requested_by','recovery_command','recovery_sha256','recovery_source_disk_mib') AND is_nullable='YES' AND column_default IS NULL`).Scan(&columns); err != nil || columns != 5 {
			t.Fatal("legacy recovery fields", columns, err)
		}
		if err := db.QueryRowContext(ctx, `SELECT count(*) FROM pg_trigger WHERE tgrelid='checkpoint_damage_fences'::regclass AND tgenabled='O' AND tgname IN ('checkpoint_damage_fence_immutable','checkpoint_damage_fence_truncate','reboot_fence_checkpoint_damage_fences','checkpoint_damage_recovery_requires_fence')`).Scan(&guards); err != nil || guards != 4 {
			t.Fatal("damage fence guards", guards, err)
		}
	}
	if err := apply(ctx, db, plan[:113]); !errors.Is(err, ErrUnknownVersion) {
		t.Fatal("downgrade", err)
	}
}
