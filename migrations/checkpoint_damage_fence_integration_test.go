//go:build integration

package migrations

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
)

const checkpointDamageFenceVersion = 96

// TestCheckpointDamageFenceMigration (CKP-10 slice S2) checks the plan
// identity, then upgrades a version-95 schema: the fence table and its
// guards exist, the new checkpoint, machine and event values are admitted
// and the old ones kept, machine_checkpoints and machines keep their
// columns, and TRUNCATE of the fences is refused. Row behavior (receipt and
// tenant delete written once, no DELETE) is pinned on PostgreSQL by the
// machines fence tests.
func TestCheckpointDamageFenceMigration(t *testing.T) {
	db, ctx := testDatabase(t)
	plan := migrationPlan()
	v := checkpointDamageFenceVersion
	if int64(len(plan)) != Version || Version != int64(v) || plan[v-1].version != int64(v) || plan[v-1].name != "checkpoint_damage_fence" || plan[v-1].checksum != fmt.Sprintf("%x", sha256.Sum256([]byte(checkpointDamageFenceSQL))) || SHA256 != plan[v-1].checksum {
		t.Fatalf("migration %d is %q", v, plan[v-1].name)
	}
	if plan[v-2].checksum != Version95SHA256 || Version95SHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(checkpointSuspendAbortSQL))) {
		t.Fatal("migration 95 identity changed")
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
	constraint := func(table, name string) string {
		var out string
		if e := db.QueryRowContext(ctx, `SELECT pg_get_constraintdef(c.oid) FROM pg_constraint c WHERE c.conrelid=$1::regclass AND c.conname=$2`, table, name).Scan(&out); e != nil {
			t.Fatal(table, name, e)
		}
		return out
	}
	checkpoints, machines := columns("machine_checkpoints"), columns("machines")
	oldStates, oldObserved, oldEvents := constraint("machine_checkpoints", "machine_checkpoints_state_check"), constraint("machines", "machines_observed_state_check"), constraint("outbox_events", "outbox_events_event_type_check")
	if e := apply(ctx, db, plan); e != nil {
		t.Fatal(e)
	}
	if columns("machine_checkpoints") != checkpoints || columns("machines") != machines {
		t.Fatal("0096 changed machine_checkpoints or machines columns")
	}
	if got := columns("checkpoint_damage_fences"); got != "challenge_id:text:NO,checkpoint_id:text:NO,class:text:NO,command:jsonb:NO,command_sha256:text:NO,completed_at:timestamp with time zone:YES,deletion_operation_id:text:YES,deletion_requested_at:timestamp with time zone:YES,disk_data_preserved:boolean:NO,machine_id:text:NO,node_id:text:NO,operation_id:text:NO,operator_disposal:boolean:NO,project_id:text:NO,reason:text:NO,receipt:jsonb:YES,requested_at:timestamp with time zone:NO,requested_by:text:NO,resume_operation_id:text:NO" {
		t.Fatal("fence columns", got)
	}
	// Every value the old constraints admitted is still admitted, and the
	// new values are added.
	for _, c := range []struct {
		old, now string
		added    []string
	}{
		{oldStates, constraint("machine_checkpoints", "machine_checkpoints_state_check"), []string{"'damage_fencing'", "'damage_fenced'"}},
		{oldObserved, constraint("machines", "machines_observed_state_check"), []string{"'checkpoint_damaged'", "'checkpoint_lost'", "'awaiting_operator_disposal'"}},
		{oldEvents, constraint("outbox_events", "outbox_events_event_type_check"), []string{"'machine.checkpoint_damaged'"}},
	} {
		for _, value := range strings.Split(c.old, "'") {
			if value != "" && !strings.ContainsAny(value, " (),=:[]") && !strings.Contains(c.now, "'"+value+"'") {
				t.Fatal("value dropped:", value)
			}
		}
		for _, value := range c.added {
			if strings.Contains(c.old, value) || !strings.Contains(c.now, value) {
				t.Fatal("value not added:", value)
			}
		}
	}
	var triggers int
	if e := db.QueryRowContext(ctx, `SELECT count(*) FROM pg_trigger WHERE tgrelid='checkpoint_damage_fences'::regclass AND tgname IN ('checkpoint_damage_fence_immutable','checkpoint_damage_fence_truncate','reboot_fence_checkpoint_damage_fences') AND NOT tgisinternal`).Scan(&triggers); e != nil || triggers != 3 {
		t.Fatal("triggers", triggers, e)
	}
	var active string
	if e := db.QueryRowContext(ctx, `SELECT pg_get_indexdef('machine_checkpoint_active'::regclass)`).Scan(&active); e != nil || !strings.Contains(active, "'damage_fencing'") || !strings.Contains(active, "'damage_fenced'") || !strings.Contains(active, "'suspend_recovery_required'") || !strings.Contains(active, "'suspend_disposed'") || !strings.Contains(active, "'suspend_aborting'") || strings.Contains(active, "'suspend_aborted'") {
		t.Fatal("active index", active, e)
	}
	if _, e := db.ExecContext(ctx, `TRUNCATE checkpoint_damage_fences`); sqlState(e) != "23514" {
		t.Fatal("TRUNCATE of retained fences", e)
	}
	if e := apply(ctx, db, plan); e != nil {
		t.Fatal(e)
	}
}
