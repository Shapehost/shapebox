//go:build integration

package migrations

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
)

// checkpointSuspendAbortVersion is this migration's number. If another
// migration takes it first, renumber the file, this constant and the plan
// entry together.
const checkpointSuspendAbortVersion = 95

// TestCheckpointSuspendAbortMigration (CKP-105 follow-up S4, migration part
// 3) checks the plan identity, then upgrades a version-94 schema: the five new
// columns are nullable, the state CHECK gains suspend_aborting and
// suspend_aborted, the active index gains suspend_aborting only (both keep
// suspend_disposed of 0094), the pairing
// CHECKs and the guard trigger exist, the 0091 held-state CHECK is replaced,
// and no other machine_checkpoints column changed. Behavior is pinned on
// PostgreSQL by machines.TestCheckpointSuspendAbort*.
func TestCheckpointSuspendAbortMigration(t *testing.T) {
	db, ctx := testDatabase(t)
	plan := migrationPlan()
	v := checkpointSuspendAbortVersion
	if int64(len(plan)) < int64(v) || plan[v-1].version != int64(v) || plan[v-1].name != "checkpoint_suspend_abort" || plan[v-1].checksum != fmt.Sprintf("%x", sha256.Sum256([]byte(checkpointSuspendAbortSQL))) {
		t.Fatalf("migration %d is %q", v, plan[v-1].name)
	}
	if Version == int64(v) && SHA256 != plan[v-1].checksum {
		t.Fatal("SHA256 constant does not match the latest migration")
	}
	if plan[v-2].checksum != Version94SHA256 || Version94SHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(checkpointSuspendResidueDisposalSQL))) {
		t.Fatal("migration 94 identity changed")
	}
	if e := apply(ctx, db, plan[:v-1]); e != nil {
		t.Fatal(e)
	}
	columns := func() string {
		var out string
		if e := db.QueryRowContext(ctx, `SELECT string_agg(column_name||':'||data_type||':'||is_nullable,',' ORDER BY column_name COLLATE "C") FROM information_schema.columns WHERE table_schema=current_schema() AND table_name='machine_checkpoints'`).Scan(&out); e != nil {
			t.Fatal(e)
		}
		return out
	}
	before := columns()
	if e := apply(ctx, db, plan[:v]); e != nil {
		t.Fatal(e)
	}
	after := sortedList(columns())
	want := sortedList(before + ",suspend_abort_command:jsonb:YES,suspend_abort_operation_id:text:YES,suspend_abort_receipt:jsonb:YES,suspend_abort_refusal:text:YES,suspend_abort_refused_at:timestamp with time zone:YES")
	if after != want {
		t.Fatalf("columns after 0095:\n%s\nwant\n%s", after, want)
	}
	var check, index, held string
	if e := db.QueryRowContext(ctx, `SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid='machine_checkpoints'::regclass AND conname='machine_checkpoints_state_check'`).Scan(&check); e != nil || !strings.Contains(check, "'suspend_aborting'") || !strings.Contains(check, "'suspend_aborted'") || !strings.Contains(check, "'suspend_recovery_required'") || !strings.Contains(check, "'suspend_disposed'") {
		t.Fatal("state check", check, e)
	}
	if e := db.QueryRowContext(ctx, `SELECT indexdef FROM pg_indexes WHERE schemaname=current_schema() AND indexname='machine_checkpoint_active'`).Scan(&index); e != nil || !strings.Contains(index, "'suspend_aborting'") || strings.Contains(index, "'suspend_aborted'") || !strings.Contains(index, "'suspend_recovery_required'") || !strings.Contains(index, "'suspend_disposed'") || !strings.Contains(index, "UNIQUE") {
		t.Fatal("active index", index, e)
	}
	if e := db.QueryRowContext(ctx, `SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid='machine_checkpoints'::regclass AND conname='machine_checkpoint_suspend_recovery_required'`).Scan(&held); e != nil || !strings.Contains(held, "suspend_abort_refusal IS NOT NULL") {
		t.Fatal("held check", held, e)
	}
	var constraints, triggers, unique int
	if e := db.QueryRowContext(ctx, `SELECT count(*) FROM pg_constraint WHERE conrelid='machine_checkpoints'::regclass AND conname IN ('machine_checkpoint_suspend_abort_pair','machine_checkpoint_suspend_abort_observation','machine_checkpoint_suspend_abort_outcome','machine_checkpoint_suspend_abort_refused_at','machine_checkpoint_suspend_aborting','machine_checkpoint_suspend_aborted','machine_checkpoint_suspend_abort_state')`).Scan(&constraints); e != nil || constraints != 7 {
		t.Fatal("constraints", constraints, e)
	}
	if e := db.QueryRowContext(ctx, `SELECT count(*) FROM pg_constraint WHERE conrelid='machine_checkpoints'::regclass AND contype IN ('u','f') AND conkey=ARRAY[(SELECT attnum FROM pg_attribute WHERE attrelid='machine_checkpoints'::regclass AND attname='suspend_abort_operation_id')]::int2[]`).Scan(&unique); e != nil || unique != 2 {
		t.Fatal("operation unique and foreign key", unique, e)
	}
	if e := db.QueryRowContext(ctx, `SELECT count(*) FROM pg_trigger WHERE tgrelid='machine_checkpoints'::regclass AND tgname IN ('checkpoint_suspend_abort_guard','checkpoint_suspend_observation_guard','checkpoint_suspend_failure_once') AND NOT tgisinternal`).Scan(&triggers); e != nil || triggers != 3 {
		t.Fatal("triggers", triggers, e)
	}
	// rv990: the 0086 deleted-owner collection trigger admits a settled
	// suspend abort with a released checkpoint reservation, and nothing else.
	var function string
	if e := db.QueryRowContext(ctx, `SELECT pg_get_functiondef('require_deleted_reboot_collection'::regproc)`).Scan(&function); e != nil || !strings.Contains(function, "c.state<>'suspend_aborted' OR EXISTS(SELECT 1 FROM machine_checkpoint_reservations h WHERE h.checkpoint_id=c.id AND h.released_at IS NULL)") {
		t.Fatal("deleted-owner collection trigger", function, e)
	}
	if e := apply(ctx, db, plan); e != nil {
		t.Fatal(e)
	}
}
