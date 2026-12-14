//go:build integration

package migrations

import (
	"context"
	"strings"
	"testing"
	"time"
)

// Hold a real writer through CREATE INDEX CONCURRENTLY's first wait. A second
// writer must still commit, and the index must include both writers' rows.
func TestOutboxPrebuildWithWriters(t *testing.T) {
	db, ctx := testDatabase(t)
	plan := migrationPlan()
	if err := apply(ctx, db, plan[:100]); err != nil {
		t.Fatal(err)
	}
	fillOperations(t, ctx, db, 256)
	const insert = `INSERT INTO outbox_events(id,operation_id,event_type,operation_revision,payload,created_at)
 SELECT id||'-'||rev,id,'machine.runtime_observed',rev,jsonb_build_object('operation_id',id,'observed_revision',rev,'observed_state','running'),
 now()-interval '2 days'+rev*interval '30 seconds' FROM operations CROSS JOIN generate_series($1::int,$2::int) rev`
	if _, err := db.ExecContext(ctx, insert, 1, 64); err != nil {
		t.Fatal(err)
	}
	conn, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	var builder int
	if err := conn.QueryRowContext(ctx, "SELECT pg_backend_pid()").Scan(&builder); err != nil {
		t.Fatal(err)
	}
	writer, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Rollback()
	if _, err := writer.ExecContext(ctx, insert, 65, 65); err != nil {
		t.Fatal(err)
	}
	var pid int
	if err := writer.QueryRowContext(ctx, "SELECT pg_backend_pid()").Scan(&pid); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := conn.ExecContext(ctx, SlowMigrations()[1].Indexes[0].Statement)
		done <- err
	}()
	for {
		var blocked bool
		if err := db.QueryRowContext(ctx, "SELECT $1::int=ANY(pg_blocking_pids($2))", pid, builder).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if blocked {
			break
		}
		select {
		case err := <-done:
			t.Fatal("build did not wait for writer", err)
		case <-time.After(5 * time.Millisecond):
		}
	}
	// Capture the failed-looking catalog state while the builder waits.
	// It will be stale by the time the final repair check reads it again.
	var schema string
	var buildingOID int64
	if err := db.QueryRowContext(ctx, `SELECT current_schema(),indexrelid FROM pg_index
 WHERE indexrelid='outbox_runtime_age'::regclass AND NOT indisvalid`).Scan(&schema, &buildingOID); err != nil {
		t.Fatal(err)
	}
	writeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if _, err := db.ExecContext(writeCtx, insert, 66, 66); err != nil {
		t.Fatal(err)
	}
	if err := writer.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	var oid int64
	if err := db.QueryRowContext(ctx, "SELECT 'outbox_runtime_age'::regclass::oid").Scan(&oid); err != nil {
		t.Fatal(err)
	}
	if oid != buildingOID {
		t.Fatal("index identity changed")
	}
	stale := UpgradeReport{Schema: schema, SlowMigrations: []SlowMigrationReport{{Version: 101, PrebuildRecommended: true, Statements: []string{"DROP INDEX CONCURRENTLY outbox_runtime_age;"}}}}
	if err := stale.confirmPrebuildRepairs(ctx, db, []prebuildRepair{{0, buildingOID, SlowMigrations()[1].Indexes[0]}}); err != nil || len(stale.SlowMigrations[0].Statements) != 0 || !strings.Contains(stale.SlowMigrations[0].Advice, "changed") {
		t.Fatal("completed prebuild retained stale repair advice", stale, err)
	}
	for range 2 {
		if err := apply(ctx, db, plan[:101]); err != nil {
			t.Fatal(err)
		}
		var kept bool
		if err := db.QueryRowContext(ctx, `SELECT indexrelid=$1 AND indisready AND indisvalid AND indislive FROM pg_index
 WHERE indexrelid='outbox_runtime_age'::regclass`, oid).Scan(&kept); err != nil || !kept || ledgerCount(t, ctx, db) != 101 {
			t.Fatal("prebuilt index changed", err)
		}
	}
	var complete int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM (SELECT operation_id FROM outbox_events WHERE event_type='machine.runtime_observed'
 GROUP BY operation_id HAVING count(*)=66 AND min(operation_revision)=1 AND max(operation_revision)=66) AS histories`).Scan(&complete); err != nil || complete != 256 {
		t.Fatal("incomplete histories", complete, err)
	}

	// Verify visibility through the index, independent of the planner's
	// preferred plan for this small relation. This is not a timing trial.
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "SET LOCAL enable_seqscan=off; SET LOCAL enable_bitmapscan=off"); err != nil {
		t.Fatal(err)
	}
	const scan = `SELECT count(*) FROM (SELECT created_at FROM outbox_events WHERE event_type='machine.runtime_observed' ORDER BY created_at) age`
	var explain string
	if err := tx.QueryRowContext(ctx, "EXPLAIN (FORMAT JSON) "+scan).Scan(&explain); err != nil || !strings.Contains(explain, `"Index Name": "outbox_runtime_age"`) {
		t.Fatal("missing index scan", explain, err)
	}
	var rows int
	if err := tx.QueryRowContext(ctx, scan).Scan(&rows); err != nil || rows != 256*66 {
		t.Fatal("index count", rows, err)
	}
}
