//go:build integration

package migrations

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
)

// checkpointSuspendRecoveryProbeVersion is this migration's number. If
// another migration takes it first, renumber the file, this constant and the
// plan entry together.
const checkpointSuspendRecoveryProbeVersion = 90

// TestCheckpointSuspendRecoveryProbeMigration (CKP-105 follow-up S2,
// migration part 2) checks the plan identity, then upgrades a version-89
// schema: the two new columns are nullable, the state CHECK and the active
// index gain suspend_recovery_required, the pairing CHECKs and the guard
// trigger exist, and no other machine_checkpoints column changed. Behavior is
// pinned on PostgreSQL by machines.TestCheckpointSuspendRecoveryProbeAndObservation.
func TestCheckpointSuspendRecoveryProbeMigration(t *testing.T) {
	db, ctx := testDatabase(t)
	plan := migrationPlan()
	v := checkpointSuspendRecoveryProbeVersion
	if int64(len(plan)) != Version || Version != int64(v) || plan[v-1].version != int64(v) || plan[v-1].name != "checkpoint_suspend_recovery_probe" || plan[v-1].checksum != fmt.Sprintf("%x", sha256.Sum256([]byte(checkpointSuspendRecoveryProbeSQL))) || SHA256 != plan[v-1].checksum {
		t.Fatalf("migration %d is %q", v, plan[v-1].name)
	}
	if plan[v-2].checksum != Version89SHA256 || Version89SHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(publicationRestoreFailureSQL))) {
		t.Fatal("migration 89 identity changed")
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
	if e := apply(ctx, db, plan); e != nil {
		t.Fatal(e)
	}
	after := sortedList(columns())
	want := sortedList(before + ",suspend_observation:jsonb:YES,suspend_probe:jsonb:YES")
	if after != want {
		t.Fatalf("columns after 0090:\n%s\nwant\n%s", after, want)
	}
	var check, index string
	if e := db.QueryRowContext(ctx, `SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid='machine_checkpoints'::regclass AND conname='machine_checkpoints_state_check'`).Scan(&check); e != nil || !strings.Contains(check, "'suspend_recovery_required'") {
		t.Fatal("state check", check, e)
	}
	if e := db.QueryRowContext(ctx, `SELECT indexdef FROM pg_indexes WHERE schemaname=current_schema() AND indexname='machine_checkpoint_active'`).Scan(&index); e != nil || !strings.Contains(index, "'suspend_recovery_required'") || !strings.Contains(index, "UNIQUE") {
		t.Fatal("active index", index, e)
	}
	var constraints, triggers int
	if e := db.QueryRowContext(ctx, `SELECT count(*) FROM pg_constraint WHERE conrelid='machine_checkpoints'::regclass AND conname IN ('machine_checkpoint_suspend_probe_failure','machine_checkpoint_suspend_observation_probe','machine_checkpoint_suspend_recovery_required')`).Scan(&constraints); e != nil || constraints != 3 {
		t.Fatal("constraints", constraints, e)
	}
	if e := db.QueryRowContext(ctx, `SELECT count(*) FROM pg_trigger WHERE tgrelid='machine_checkpoints'::regclass AND tgname IN ('checkpoint_suspend_observation_guard','checkpoint_suspend_failure_once') AND NOT tgisinternal`).Scan(&triggers); e != nil || triggers != 2 {
		t.Fatal("triggers", triggers, e)
	}
	if e := apply(ctx, db, plan); e != nil {
		t.Fatal(e)
	}
}
