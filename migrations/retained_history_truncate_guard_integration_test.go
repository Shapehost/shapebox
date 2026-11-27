//go:build integration

package migrations

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

// retainedHistoryTruncateGuardVersion is this migration's number. If another
// migration takes it first, renumber the file and this constant together.
const retainedHistoryTruncateGuardVersion = 82

// SEC-83 (migration 0082): retained history that refuses DELETE now refuses
// TRUNCATE too, including a TRUNCATE ... CASCADE reaching it from a parent,
// and an upgrade keeps existing rows.
func TestRetainedHistoryTruncateGuardMigration(t *testing.T) {
	db, ctx := testDatabase(t)
	plan := migrationPlan()
	v := retainedHistoryTruncateGuardVersion
	if plan[v-1].name != "retained_history_truncate_guard" || plan[v-1].checksum != fmt.Sprintf("%x", sha256.Sum256([]byte(retainedHistoryTruncateGuardSQL))) {
		t.Fatalf("migration %d is %q", v, plan[v-1].name)
	}
	if e := apply(ctx, db, plan[:v-1]); e != nil {
		t.Fatal(e)
	}
	// Before the upgrade the gap is real: the row trigger refuses DELETE but
	// TRUNCATE of the same table succeeds (rolled back here).
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.ExecContext(ctx, `TRUNCATE node_ca_retired`); err != nil {
		t.Fatal("pre-upgrade TRUNCATE", err)
	}
	tx.Rollback()
	var before int
	if err = db.QueryRowContext(ctx, `SELECT count(*) FROM node_ca_rotation`).Scan(&before); err != nil || before != 1 {
		t.Fatal("rotation row", before, err)
	}
	for i := 0; i < 2; i++ {
		if e := Apply(ctx, db); e != nil {
			t.Fatal(e)
		}
	}
	var after, guards int
	if err = db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM node_ca_rotation),(SELECT count(*) FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid WHERE c.relnamespace=current_schema()::regnamespace AND t.tgname LIKE '%\_no\_truncate' AND t.tgfoid='refuse_retained_history_truncate'::regproc)`).Scan(&after, &guards); err != nil {
		t.Fatal(err)
	}
	if after != before || guards != 33 {
		t.Fatalf("rows %d->%d, %d guards", before, after, guards)
	}
	for _, stmt := range []string{
		`TRUNCATE node_ca_retired`,
		`TRUNCATE node_ca_rotation`,
		`TRUNCATE checkpoint_resume_attempts CASCADE`,
		`TRUNCATE machine_reboot_collection_grants`,
		// A parent's CASCADE reaches the retained child and is refused there.
		`TRUNCATE machine_checkpoints CASCADE`,
		// 0070 retired publication receipts, whose DELETE fence is conditional.
		`TRUNCATE snapshot_publication_cancellations`,
		`TRUNCATE snapshot_publication_dispatch CASCADE`,
		`TRUNCATE snapshot_publications CASCADE`,
	} {
		_, err = db.ExecContext(ctx, stmt)
		var pg *pgconn.PgError
		if !errors.As(err, &pg) || pg.Code != "23514" {
			t.Errorf("%s: %v", stmt, err)
		}
	}
	if err = db.QueryRowContext(ctx, `SELECT count(*) FROM node_ca_rotation`).Scan(&after); err != nil || after != before {
		t.Fatal("rotation row lost", after, err)
	}
}
