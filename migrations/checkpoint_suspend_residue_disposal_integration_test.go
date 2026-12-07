//go:build integration

package migrations

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
)

// checkpointSuspendResidueDisposalVersion is this migration's number. If
// another migration takes it first, renumber the file, this constant and the
// plan entry together.
const checkpointSuspendResidueDisposalVersion = 94

// TestCheckpointSuspendResidueDisposalMigration (CKP-105 follow-up S5b)
// checks the plan identity, then upgrades a version-93 schema: no column of
// machine_checkpoints changed, the state CHECK and the active index gain
// suspend_disposed, the disposal table, its guard and its TRUNCATE refusal
// exist, and the state guard on machine_checkpoints exists. Behavior is pinned
// on PostgreSQL by machines.TestCheckpointSuspendResidueDisposal*.
func TestCheckpointSuspendResidueDisposalMigration(t *testing.T) {
	db, ctx := testDatabase(t)
	plan := migrationPlan()
	v := checkpointSuspendResidueDisposalVersion
	if int64(len(plan)) != Version || Version != int64(v) || plan[v-1].version != int64(v) || plan[v-1].name != "checkpoint_suspend_residue_disposal" || plan[v-1].checksum != fmt.Sprintf("%x", sha256.Sum256([]byte(checkpointSuspendResidueDisposalSQL))) || SHA256 != plan[v-1].checksum {
		t.Fatalf("migration %d is %q", v, plan[v-1].name)
	}
	if plan[v-2].checksum != Version93SHA256 || Version93SHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(checkpointDamageDiagnosisSQL))) {
		t.Fatal("migration 93 identity changed")
	}
	if e := apply(ctx, db, plan[:v-1]); e != nil {
		t.Fatal(e)
	}
	columns := func(table string) string {
		var out string
		if e := db.QueryRowContext(ctx, `SELECT COALESCE(string_agg(column_name||':'||data_type||':'||is_nullable,',' ORDER BY column_name COLLATE "C"),'') FROM information_schema.columns WHERE table_schema=current_schema() AND table_name=$1`, table).Scan(&out); e != nil {
			t.Fatal(e)
		}
		return out
	}
	checkpoints, machines := columns("machine_checkpoints"), columns("machines")
	if columns("checkpoint_suspend_residue_disposals") != "" {
		t.Fatal("disposal table before 0094")
	}
	if e := apply(ctx, db, plan); e != nil {
		t.Fatal(e)
	}
	if columns("machine_checkpoints") != checkpoints || columns("machines") != machines {
		t.Fatal("0094 changed machine_checkpoints or machines columns")
	}
	want := "admitted_at:timestamp with time zone:NO,checkpoint_id:text:NO,command:jsonb:NO,command_sha256:text:NO,completed_at:timestamp with time zone:YES,issuer_id:text:NO,machine_id:text:NO,node_id:text:NO,operation_id:text:NO,project_id:text:NO,receipt:jsonb:YES,receipt_sha256:text:YES"
	if got := columns("checkpoint_suspend_residue_disposals"); got != want {
		t.Fatalf("disposal columns:\n%s\nwant\n%s", got, want)
	}
	var check, index string
	if e := db.QueryRowContext(ctx, `SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid='machine_checkpoints'::regclass AND conname='machine_checkpoints_state_check'`).Scan(&check); e != nil || !strings.Contains(check, "'suspend_disposed'") || !strings.Contains(check, "'suspend_recovery_required'") {
		t.Fatal("state check", check, e)
	}
	if e := db.QueryRowContext(ctx, `SELECT indexdef FROM pg_indexes WHERE schemaname=current_schema() AND indexname='machine_checkpoint_active'`).Scan(&index); e != nil || !strings.Contains(index, "'suspend_disposed'") || !strings.Contains(index, "'suspend_recovery_required'") || !strings.Contains(index, "UNIQUE") {
		t.Fatal("active index", index, e)
	}
	var n int
	if e := db.QueryRowContext(ctx, `SELECT count(*) FROM pg_constraint WHERE conrelid='machine_checkpoints'::regclass AND conname='machine_checkpoint_suspend_disposed'`).Scan(&n); e != nil || n != 1 {
		t.Fatal("disposed constraint", n, e)
	}
	for table, names := range map[string][]string{"machine_checkpoints": {"checkpoint_suspend_disposed_guard"}, "checkpoint_suspend_residue_disposals": {"checkpoint_suspend_residue_disposal_guard", "checkpoint_suspend_residue_disposal_truncate"}} {
		for _, name := range names {
			if e := db.QueryRowContext(ctx, `SELECT count(*) FROM pg_trigger WHERE tgrelid=$1::regclass AND tgname=$2 AND NOT tgisinternal AND tgenabled<>'D'`, table, name).Scan(&n); e != nil || n != 1 {
				t.Fatal("trigger", table, name, n, e)
			}
		}
	}
	if _, e := db.ExecContext(ctx, `TRUNCATE checkpoint_suspend_residue_disposals`); e == nil || !strings.Contains(e.Error(), "23514") && !strings.Contains(e.Error(), "retained") {
		t.Fatal("TRUNCATE accepted", e)
	}
	if e := apply(ctx, db, plan); e != nil {
		t.Fatal(e)
	}
}
