//go:build integration

package migrations

import (
	"errors"
	"testing"
)

func TestUpgradeCheckpointIncidentCordonFrom112(t *testing.T) {
	db, ctx := testDatabase(t)
	plan := migrationPlan()[:113]
	if plan[111].checksum != Version112SHA256 || plan[112].name != "checkpoint_incident_cordon" {
		t.Fatal("migration identity")
	}
	if err := apply(ctx, db, plan[:112]); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := apply(ctx, db, plan); err != nil {
			t.Fatal(err)
		}
		var nullable bool
		if err := db.QueryRowContext(ctx, `SELECT is_nullable='YES' AND data_type='bigint' AND column_default IS NULL FROM information_schema.columns WHERE table_schema=current_schema() AND table_name='checkpoint_damage_fences' AND column_name='incident_sequence'`).Scan(&nullable); err != nil || !nullable {
			t.Fatal("legacy cordon must be unknown", err)
		}
	}
	if err := apply(ctx, db, plan[:112]); !errors.Is(err, ErrUnknownVersion) {
		t.Fatal("downgrade", err)
	}
}
