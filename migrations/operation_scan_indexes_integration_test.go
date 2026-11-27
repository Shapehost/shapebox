//go:build integration

package migrations

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

// operationScanIndexesVersion is this migration's number. If another migration
// takes it first, renumber the file and this constant together.
const operationScanIndexesVersion = 80

var operationScanIndexes = map[string]string{
	"operations_action_status":      "CREATE INDEX operations_action_status ON operations(action, status)",
	"operations_created":            "CREATE INDEX operations_created ON operations(created_at, id)",
	"operation_transitions_created": "CREATE INDEX operation_transitions_created ON operation_transitions(created_at, operation_id, transition_key)",
}

// OPS-14/OPS-17 (migration 0080): the observability reads in
// internal/machines/observability.go can use the new indexes. Plans are read
// with sequential and bitmap scans disabled, so the check does not depend on table size
// or statistics; the measured plans at 1M operations / 5M transitions are in
// the PR and docs/operator/upgrade.md.
func TestOperationScanIndexesMigration(t *testing.T) {
	db, ctx := testDatabase(t)
	plan := migrationPlan()
	v := operationScanIndexesVersion
	if plan[v-1].name != "operation_scan_indexes" || plan[v-1].checksum != fmt.Sprintf("%x", sha256.Sum256([]byte(operationScanIndexesSQL))) {
		t.Fatalf("migration %d is %q", v, plan[v-1].name)
	}
	if e := apply(ctx, db, plan[:v-1]); e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 2; i++ {
		if e := Apply(ctx, db); e != nil {
			t.Fatal(e)
		}
	}
	var n int
	if e := db.QueryRowContext(ctx, `SELECT count(*) FROM pg_index i JOIN pg_class c ON c.oid=i.indexrelid WHERE c.relnamespace=current_schema()::regnamespace AND c.relname IN ('operations_action_status','operations_created','operation_transitions_created') AND i.indisvalid AND NOT i.indisunique`).Scan(&n); e != nil || n != 3 {
		t.Fatalf("indexes %d %v", n, e)
	}
	tx, e := db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	if _, e = tx.ExecContext(ctx, `SET LOCAL enable_seqscan=off; SET LOCAL enable_bitmapscan=off`); e != nil {
		t.Fatal(e)
	}
	// Copies of the queries in internal/machines/observability.go
	// (ObservabilitySnapshot, RecentOperations, OperationStepSamples).
	queries := map[string]string{
		`SELECT action,status,count(*) FROM operations GROUP BY action,status LIMIT 4096`:                        "using operations_action_status on operations",
		`SELECT id,action,status,revision,created_at FROM operations ORDER BY created_at DESC,id DESC LIMIT 200`: "using operations_created on operations",
		`SELECT t.created_at,t.operation_id,t.transition_key,o.action,t.target_status,COALESCE(p.target_status,'pending'),
 EXTRACT(EPOCH FROM t.created_at-COALESCE(p.created_at,o.created_at))::float8,EXTRACT(EPOCH FROM t.created_at-o.created_at)::float8
 FROM operation_transitions t JOIN operations o ON o.id=t.operation_id
 LEFT JOIN operation_transitions p ON p.operation_id=t.operation_id AND p.resulting_revision=t.expected_revision
 WHERE (t.created_at,t.operation_id,t.transition_key)>('2026-01-01T00:00:00Z'::timestamptz,'','') AND t.created_at<=clock_timestamp()-make_interval(secs=>10)
 ORDER BY t.created_at,t.operation_id,t.transition_key LIMIT 4096`: "using operation_transitions_created on operation_transitions t",
	}
	for q, want := range queries {
		rows, e := tx.QueryContext(ctx, "EXPLAIN "+q)
		if e != nil {
			t.Fatal(e)
		}
		var lines []string
		for rows.Next() {
			var line string
			if e = rows.Scan(&line); e != nil {
				t.Fatal(e)
			}
			lines = append(lines, line)
		}
		if e = rows.Err(); e != nil {
			t.Fatal(e)
		}
		rows.Close()
		if text := strings.Join(lines, "\n"); !strings.Contains(text, want) {
			t.Errorf("plan lacks %q:\n%s", want, text)
		}
	}
}

// An operator may build the indexes CONCURRENTLY before the upgrade
// (docs/operator/upgrade.md). The migration accepts them only when each is
// valid and exactly as defined; otherwise it fails and records nothing.
func TestOperationScanIndexesPrebuilt(t *testing.T) {
	plan := migrationPlan()
	v := operationScanIndexesVersion
	t.Run("matching", func(t *testing.T) {
		db, ctx := testDatabase(t)
		if e := apply(ctx, db, plan[:v-1]); e != nil {
			t.Fatal(e)
		}
		for name, def := range operationScanIndexes {
			if _, e := db.ExecContext(ctx, strings.Replace(def, "CREATE INDEX "+name, "CREATE INDEX CONCURRENTLY "+name, 1)); e != nil {
				t.Fatal(e)
			}
		}
		if e := Apply(ctx, db); e != nil {
			t.Fatal(e)
		}
	})
	for name, def := range map[string]string{
		"operations_created":            "CREATE INDEX operations_created ON operations(created_at)",
		"operations_action_status":      "CREATE INDEX operations_action_status ON operations(status, action)",
		"operation_transitions_created": "CREATE UNIQUE INDEX operation_transitions_created ON operation_transitions(created_at, operation_id, transition_key)",
	} {
		t.Run("differs/"+name, func(t *testing.T) {
			db, ctx := testDatabase(t)
			if e := apply(ctx, db, plan[:v-1]); e != nil {
				t.Fatal(e)
			}
			if _, e := db.ExecContext(ctx, def); e != nil {
				t.Fatal(e)
			}
			e := Apply(ctx, db)
			var pg *pgconn.PgError
			if !errors.As(e, &pg) || pg.Code != "42P07" || !strings.Contains(pg.Message, name) {
				t.Fatalf("apply with %s: %v", def, e)
			}
			var applied int64
			if e = db.QueryRowContext(ctx, `SELECT max(version) FROM schema_migrations`).Scan(&applied); e != nil || applied != int64(v-1) {
				t.Fatalf("applied %d %v", applied, e)
			}
		})
	}
}
