//go:build integration

package migrations

import (
	"errors"
	"testing"
)

func TestUpgradeCheckpointCleanupInspectionsFrom116(t *testing.T) {
	db, ctx := testDatabase(t)
	plan := migrationPlan()[:117]
	if plan[115].checksum != Version116SHA256 || plan[116].name != "checkpoint_cleanup_inspections" {
		t.Fatal("migration identity")
	}
	if err := apply(ctx, db, plan[:116]); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := apply(ctx, db, plan); err != nil {
			t.Fatal(err)
		}
		var columns string
		if err := db.QueryRowContext(ctx, `
SELECT string_agg(column_name || ':' || data_type || ':' || is_nullable, ',' ORDER BY ordinal_position)
FROM information_schema.columns
WHERE table_schema=current_schema() AND table_name='checkpoint_cleanup_inspections'`).Scan(&columns); err != nil {
			t.Fatal(err)
		}
		if columns != "checkpoint_id:text:NO,machine_id:text:NO,operation_id:text:NO,challenge:text:NO,inspection_sha256:text:NO,issued_at:timestamp with time zone:NO,expires_at:timestamp with time zone:NO,diagnosis:jsonb:YES,recorded_at:timestamp with time zone:YES" {
			t.Fatal("inspection columns", columns)
		}
		var guards, rows int
		if err := db.QueryRowContext(ctx, `
SELECT count(*), (SELECT count(*) FROM checkpoint_cleanup_inspections)
FROM pg_trigger WHERE tgrelid='checkpoint_cleanup_inspections'::regclass
 AND NOT tgisinternal AND tgenabled='O'
 AND tgname IN ('checkpoint_cleanup_inspection_immutable','checkpoint_cleanup_inspection_truncate','reboot_fence_checkpoint_cleanup_inspections')`).Scan(&guards, &rows); err != nil || guards != 3 || rows != 0 {
			t.Fatal("inspection guards and rows", guards, rows, err)
		}
		if _, err := db.ExecContext(ctx, "TRUNCATE checkpoint_cleanup_inspections"); sqlState(err) != "23514" {
			t.Fatal("truncate inspection history", err)
		}
	}
	if err := apply(ctx, db, plan[:116]); !errors.Is(err, ErrUnknownVersion) {
		t.Fatal("downgrade", err)
	}
}
