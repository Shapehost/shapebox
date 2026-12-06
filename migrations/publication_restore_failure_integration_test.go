//go:build integration

package migrations

import (
	"crypto/sha256"
	"fmt"
	"testing"
)

// publicationRestoreFailureVersion is this migration's number. If another
// migration takes it first, renumber the file, this constant and the plan
// entry together.
const publicationRestoreFailureVersion = 89

// TestPublicationRestoreFailureMigration (SNP-56 (a)) pins 0089's identity
// and upgrades a version-88 schema: one new table with its bounds and the
// once-only terminal trigger, and no change to the abort table it requests
// through. Behavior is pinned on PostgreSQL by
// machines.TestPublicationRestoreTerminalFailureReleasesThroughAbort.
func TestPublicationRestoreFailureMigration(t *testing.T) {
	db, ctx := testDatabase(t)
	plan := migrationPlan()
	v := publicationRestoreFailureVersion
	if int64(len(plan)) < int64(v) || plan[v-1].version != int64(v) || plan[v-1].name != "publication_restore_failure" || plan[v-1].checksum != fmt.Sprintf("%x", sha256.Sum256([]byte(publicationRestoreFailureSQL))) || Version89SHA256 != plan[v-1].checksum {
		t.Fatalf("migration %d is %q", v, plan[v-1].name)
	}
	if plan[v-2].checksum != Version88SHA256 || Version88SHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(sessionRecordRetentionSQL))) {
		t.Fatal("migration 88 identity changed")
	}
	if e := apply(ctx, db, plan[:v-1]); e != nil {
		t.Fatal(e)
	}
	abortColumns := func() string {
		var out string
		if e := db.QueryRowContext(ctx, `SELECT string_agg(column_name||':'||data_type||':'||is_nullable,',' ORDER BY column_name COLLATE "C") FROM information_schema.columns WHERE table_schema=current_schema() AND table_name='publication_restore_aborts'`).Scan(&out); e != nil {
			t.Fatal(e)
		}
		return out
	}
	before := abortColumns()
	if e := apply(ctx, db, plan[:v]); e != nil {
		t.Fatal(e)
	}
	if after := abortColumns(); after != before {
		t.Fatalf("publication_restore_aborts changed:\n%s\n%s", before, after)
	}
	var columns, checks, triggers, indexes int
	if e := db.QueryRowContext(ctx, `SELECT
 (SELECT count(*) FROM information_schema.columns WHERE table_schema=current_schema() AND table_name='publication_restore_failures'),
 (SELECT count(*) FROM pg_constraint WHERE conrelid='publication_restore_failures'::regclass AND contype='c'),
 (SELECT count(*) FROM pg_trigger WHERE tgrelid='publication_restore_failures'::regclass AND tgname='publication_restore_terminal_failure_once' AND NOT tgisinternal),
 (SELECT count(*) FROM pg_indexes WHERE schemaname=current_schema() AND indexname='publication_restore_failures_terminal')`).Scan(&columns, &checks, &triggers, &indexes); e != nil {
		t.Fatal(e)
	}
	// 11 columns; 5 column CHECKs (last_class, last_attempt_id, reports,
	// terminal_failures, terminal_class) and 5 table CHECKs.
	if columns != 11 || checks != 10 || triggers != 1 || indexes != 1 {
		t.Fatal(columns, checks, triggers, indexes)
	}
	// A replay of the full plan verifies every identity.
	if e := Apply(ctx, db); e != nil {
		t.Fatal(e)
	}
}
