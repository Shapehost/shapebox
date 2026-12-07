//go:build integration

package migrations

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
)

// rebootCheckpointDeletedOwnerVersion is this migration's number. If another
// migration takes it first, renumber the file, this constant and the plan
// entry together.
const rebootCheckpointDeletedOwnerVersion = 96

// TestRebootCheckpointDeletedOwnerMigration (CKP-102 CD1/CD2, CKP-118) checks
// the plan identity, then upgrades a version-95 schema: the collection table
// gains the nullable checkpoint_cleanup_operation_id authority column, the
// one-authority CHECK names four columns, the immutability, release and
// collection-authority triggers and both TRUNCATE refusals exist, the
// deleted-owner collection trigger admits suspend_disposed, and no
// machine_checkpoints column changed. Behavior is pinned on PostgreSQL by
// machines.TestCheckpointDeletedAnchorIsImmutable and
// machines.TestRebootRegistration*CheckpointDeletedOwner.
func TestRebootCheckpointDeletedOwnerMigration(t *testing.T) {
	db, ctx := testDatabase(t)
	plan := migrationPlan()
	v := rebootCheckpointDeletedOwnerVersion
	if int64(len(plan)) < int64(v) || plan[v-1].version != int64(v) || plan[v-1].name != "reboot_checkpoint_deleted_owner" || plan[v-1].checksum != fmt.Sprintf("%x", sha256.Sum256([]byte(rebootCheckpointDeletedOwnerSQL))) {
		t.Fatalf("migration %d is %q", v, plan[v-1].name)
	}
	if Version == int64(v) && SHA256 != plan[v-1].checksum {
		t.Fatal("SHA256 constant does not match the latest migration")
	}
	if plan[v-2].checksum != Version95SHA256 || Version95SHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(checkpointSuspendAbortSQL))) {
		t.Fatal("migration 95 identity changed")
	}
	if e := apply(ctx, db, plan[:v-1]); e != nil {
		t.Fatal(e)
	}
	columns := func(table string) string {
		var out string
		if e := db.QueryRowContext(ctx, `SELECT string_agg(column_name||':'||data_type||':'||is_nullable,',' ORDER BY column_name COLLATE "C") FROM information_schema.columns WHERE table_schema=current_schema() AND table_name=$1`, table).Scan(&out); e != nil {
			t.Fatal(e)
		}
		return out
	}
	checkpoints, collections := columns("machine_checkpoints"), columns("machine_reboot_collections")
	if e := apply(ctx, db, plan[:v]); e != nil {
		t.Fatal(e)
	}
	if columns("machine_checkpoints") != checkpoints {
		t.Fatal("machine_checkpoints columns changed")
	}
	if after, want := sortedList(columns("machine_reboot_collections")), sortedList(collections+",checkpoint_cleanup_operation_id:text:YES"); after != want {
		t.Fatalf("collection columns:\n%s\nwant\n%s", after, want)
	}
	var check string
	if e := db.QueryRowContext(ctx, `SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid='machine_reboot_collections'::regclass AND conname='machine_reboot_collections_one_authority'`).Scan(&check); e != nil || !strings.Contains(check, "checkpoint_cleanup_operation_id") || !strings.Contains(check, "deletion_operation_id") {
		t.Fatal("one-authority check", check, e)
	}
	for table, triggers := range map[string][]string{
		"machine_checkpoints":             {"machine_checkpoint_cleanup_history", "machine_checkpoint_cleanup_truncate"},
		"machine_checkpoint_reservations": {"machine_checkpoint_cleanup_release_history", "machine_checkpoint_reservation_cleanup_truncate"},
		"machine_reboot_collections":      {"reboot_checkpoint_deleted_collection_authority", "reboot_deleted_collection_authority"},
	} {
		for _, name := range triggers {
			var enabled string
			if e := db.QueryRowContext(ctx, `SELECT tgenabled FROM pg_trigger WHERE tgrelid=$1::regclass AND tgname=$2 AND NOT tgisinternal`, table, name).Scan(&enabled); e != nil || enabled != "O" {
				t.Fatal("trigger", table, name, enabled, e)
			}
		}
	}
	var body string
	if e := db.QueryRowContext(ctx, `SELECT prosrc FROM pg_proc WHERE proname='require_deleted_reboot_collection'`).Scan(&body); e != nil || !strings.Contains(body, "'suspend_disposed'") || !strings.Contains(body, "'suspend_aborted'") {
		t.Fatal("deleted-owner collection trigger", e)
	}
}
