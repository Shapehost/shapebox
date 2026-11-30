//go:build integration

package migrations

import (
	"crypto/sha256"
	"fmt"
	"sort"
	"strings"
	"testing"
)

// checkpointSuspendFailureVersion is this migration's number. #821 took 0086
// first, so this is 0087. If another migration takes it first, renumber the
// file, this constant and the plan entry together.
const checkpointSuspendFailureVersion = 87

// TestCheckpointSuspendFailureMigration (CKP-105 follow-up S1, migration part
// 1) checks the plan identity, then upgrades a version-86 schema: the two new
// columns are nullable, their CHECKs and the once-only trigger exist, and no
// other machine_checkpoints column changed. Behavior is pinned on PostgreSQL by
// machines.TestCheckpointSuspendFailureRecordedOnce.
func TestCheckpointSuspendFailureMigration(t *testing.T) {
	db, ctx := testDatabase(t)
	plan := migrationPlan()
	v := checkpointSuspendFailureVersion
	if int64(len(plan)) != Version || int64(v) != Version || plan[v-1].version != int64(v) || plan[v-1].name != "checkpoint_suspend_failure" || plan[v-1].checksum != fmt.Sprintf("%x", sha256.Sum256([]byte(checkpointSuspendFailureSQL))) || SHA256 != plan[v-1].checksum {
		t.Fatalf("migration %d is %q", v, plan[v-1].name)
	}
	if plan[v-2].checksum != Version86SHA256 || Version86SHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(rebootDeletedOwnerCollectionSQL))) {
		t.Fatal("migration 86 identity changed")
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
	want := sortedList(before + ",suspend_failure:jsonb:YES,suspend_failure_recorded_at:timestamp with time zone:YES")
	if after != want {
		t.Fatalf("columns after 0087:\n%s\nwant\n%s", after, want)
	}
	var constraints, triggers int
	if e := db.QueryRowContext(ctx, `SELECT count(*) FROM pg_constraint WHERE conrelid='machine_checkpoints'::regclass AND conname IN ('machine_checkpoint_suspend_failure_pair','machine_checkpoint_suspend_failure_command')`).Scan(&constraints); e != nil || constraints != 2 {
		t.Fatal("constraints", constraints, e)
	}
	if e := db.QueryRowContext(ctx, `SELECT count(*) FROM pg_trigger WHERE tgrelid='machine_checkpoints'::regclass AND tgname='checkpoint_suspend_failure_once' AND NOT tgisinternal`).Scan(&triggers); e != nil || triggers != 1 {
		t.Fatal("trigger", triggers, e)
	}
	// A replay of the full plan is a no-op that verifies every identity.
	if e := apply(ctx, db, plan); e != nil {
		t.Fatal(e)
	}
}

// sortedList sorts a comma-separated list bytewise.
func sortedList(list string) string {
	items := strings.Split(list, ",")
	sort.Strings(items)
	return strings.Join(items, ",")
}
