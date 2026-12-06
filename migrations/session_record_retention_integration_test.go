//go:build integration

package migrations

import (
	"crypto/sha256"
	"fmt"
	"testing"
)

// sessionRecordRetentionVersion is this migration's number. It was proposed as
// 0087 and renumbered after #850 (checkpoint_suspend_failure) took that number.
// If another migration takes it first, renumber the file, this constant and
// the plan entry together.
const sessionRecordRetentionVersion = 88

// TestSessionRecordRetentionMigration pins 0088's identity and checks that it
// upgrades a version-87 schema into the tombstone table, the ended_at column,
// the live and prune indexes, and the guards internal/machines exercises
// (session_retention_integration_test.go).
func TestSessionRecordRetentionMigration(t *testing.T) {
	db, ctx := testDatabase(t)
	plan := migrationPlan()
	v := sessionRecordRetentionVersion
	if int64(len(plan)) < int64(v) || plan[v-1].version != int64(v) || plan[v-1].name != "session_record_retention" || plan[v-1].checksum != fmt.Sprintf("%x", sha256.Sum256([]byte(sessionRecordRetentionSQL))) || Version88SHA256 != plan[v-1].checksum {
		t.Fatalf("migration %d is %q", v, plan[v-1].name)
	}
	if plan[v-2].checksum != Version87SHA256 || Version87SHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(checkpointSuspendFailureSQL))) {
		t.Fatal("migration 87 identity changed")
	}
	if e := apply(ctx, db, plan[:v-1]); e != nil {
		t.Fatal(e)
	}
	if e := apply(ctx, db, plan[:v]); e != nil {
		t.Fatal(e)
	}
	// pg_trigger is database-wide: count only this test's schema, or a
	// package migrating another schema of the same database at the same
	// time (go test runs packages in parallel) adds its triggers.
	var tables, columns, indexes, triggers int
	if e := db.QueryRowContext(ctx, `SELECT
 (SELECT count(*) FROM pg_tables WHERE schemaname=current_schema() AND tablename='session_record_tombstones'),
 (SELECT count(*) FROM information_schema.columns WHERE table_schema=current_schema() AND table_name='file_transfers' AND column_name='ended_at' AND is_nullable='YES'),
 (SELECT count(*) FROM pg_indexes WHERE schemaname=current_schema() AND indexname IN('terminal_sessions_project_live','terminal_sessions_expiry','desktop_sessions_project_live','desktop_sessions_expiry','preview_routes_project_live','preview_routes_expiry','file_transfers_project_live','file_transfers_ended','file_transfers_unstamped_ended')),
 (SELECT count(*) FROM pg_trigger WHERE tgrelid IN(SELECT oid FROM pg_class WHERE relnamespace=current_schema()::regnamespace) AND NOT tgisinternal AND tgname IN('terminal_session_tombstoned','desktop_session_tombstoned','file_transfer_tombstoned','preview_route_tombstoned','terminal_session_tombstone_required','desktop_session_tombstone_required','file_transfer_tombstone_required','preview_route_tombstone_required','session_record_tombstone_immutable','session_record_tombstone_truncate','preview_route_host_release'))`).Scan(&tables, &columns, &indexes, &triggers); e != nil {
		t.Fatal(e)
	}
	if tables != 1 || columns != 1 || indexes != 9 || triggers != 11 {
		t.Fatal(tables, columns, indexes, triggers)
	}
	var deferred int
	if e := db.QueryRowContext(ctx, `SELECT count(*) FROM pg_trigger WHERE tgrelid IN(SELECT oid FROM pg_class WHERE relnamespace=current_schema()::regnamespace) AND tgname IN('terminal_session_tombstone_required','desktop_session_tombstone_required','file_transfer_tombstone_required','preview_route_tombstone_required') AND tgdeferrable AND tginitdeferred`).Scan(&deferred); e != nil || deferred != 4 {
		t.Fatal("tombstone checks must run at commit", deferred, e)
	}
}
