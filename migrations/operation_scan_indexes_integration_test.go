//go:build integration

package migrations

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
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
	// pg_get_indexdef spells out every one of these differences, so each must
	// be refused rather than skipped by CREATE INDEX IF NOT EXISTS.
	for _, c := range []struct{ name, def string }{
		{"operations_created", "CREATE INDEX operations_created ON operations(created_at)"},
		{"operations_action_status", "CREATE INDEX operations_action_status ON operations(status, action)"},
		{"operation_transitions_created", "CREATE UNIQUE INDEX operation_transitions_created ON operation_transitions(created_at, operation_id, transition_key)"},
		{"operations_action_status", "CREATE INDEX operations_action_status ON operations(action text_pattern_ops, status)"},
		{"operations_action_status", `CREATE INDEX operations_action_status ON operations(action COLLATE "C", status)`},
		{"operations_created", "CREATE INDEX operations_created ON operations(created_at, id) WHERE status <> 'pending'"},
		{"operations_created", "CREATE INDEX operations_created ON operations(created_at) INCLUDE (id)"},
		{"operations_created", "CREATE INDEX operations_created ON operations(created_at DESC, id DESC)"},
		{"operations_created", "CREATE INDEX operations_created ON operations(created_at NULLS FIRST, id)"},
		{"operations_created", "CREATE INDEX operations_created ON operations USING hash (created_at)"},
		{"operations_created", "CREATE INDEX operations_created ON operation_transitions(created_at, operation_id)"},
		{"operations_created", "CREATE TABLE operations_created (created_at timestamptz, id text)"},
		{"operation_transitions_created", "CREATE INDEX operation_transitions_created ON operation_transitions(created_at, operation_id, transition_key) WITH (fillfactor=50)"},
	} {
		name, def := c.name, c.def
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

// A concurrent build that is interrupted leaves an INVALID index under the
// expected name and with the expected definition. IF NOT EXISTS would skip it,
// so the check must refuse it.
func TestOperationScanIndexesInvalidPrebuilt(t *testing.T) {
	db, ctx := testDatabase(t)
	plan := migrationPlan()
	v := operationScanIndexesVersion
	if e := apply(ctx, db, plan[:v-1]); e != nil {
		t.Fatal(e)
	}
	// An open snapshot makes the concurrent build wait in its last phase,
	// where the statement timeout cancels it after the catalog entry exists.
	reader, e := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead})
	if e != nil {
		t.Fatal(e)
	}
	defer reader.Rollback()
	var n int
	if e = reader.QueryRowContext(ctx, `SELECT count(*) FROM operations`).Scan(&n); e != nil {
		t.Fatal(e)
	}
	builder, e := db.Conn(ctx)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = builder.ExecContext(ctx, `SET statement_timeout='1s'`); e != nil {
		t.Fatal(e)
	}
	_, e = builder.ExecContext(ctx, `CREATE INDEX CONCURRENTLY operations_created ON operations(created_at, id)`)
	var pg *pgconn.PgError
	if !errors.As(e, &pg) || pg.Code != "57014" {
		t.Fatalf("concurrent build: %v", e)
	}
	builder.ExecContext(ctx, `RESET statement_timeout`)
	builder.Close()
	reader.Rollback()
	var valid bool
	if e = db.QueryRowContext(ctx, `SELECT i.indisvalid FROM pg_index i JOIN pg_class c ON c.oid=i.indexrelid WHERE c.relname='operations_created' AND c.relnamespace=current_schema()::regnamespace`).Scan(&valid); e != nil || valid {
		t.Fatalf("interrupted build valid=%v %v", valid, e)
	}
	e = Apply(ctx, db)
	if !errors.As(e, &pg) || pg.Code != "42P07" || !strings.Contains(pg.Message, "operations_created") {
		t.Fatalf("apply over invalid index: %v", e)
	}
	// The documented remedy: drop it, then the migration builds it again.
	if _, e = db.ExecContext(ctx, `DROP INDEX CONCURRENTLY operations_created`); e != nil {
		t.Fatal(e)
	}
	if e = Apply(ctx, db); e != nil {
		t.Fatal(e)
	}
}

// Plain CREATE INDEX takes a SHARE lock. A long reader (ACCESS SHARE) does not
// delay it. An open writer (ROW EXCLUSIVE) does: the build waits until the
// runner's deadline, and the whole transaction rolls back without recording
// anything or leaving an index, so the older schema stays intact.
func TestOperationScanIndexesLockWait(t *testing.T) {
	plan := migrationPlan()
	v := operationScanIndexesVersion
	t.Run("reader", func(t *testing.T) {
		db, ctx := testDatabase(t)
		if e := apply(ctx, db, plan[:v-1]); e != nil {
			t.Fatal(e)
		}
		reader, e := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead})
		if e != nil {
			t.Fatal(e)
		}
		defer reader.Rollback()
		var n int
		if e = reader.QueryRowContext(ctx, `SELECT count(*) FROM operations o JOIN operation_transitions t ON t.operation_id=o.id`).Scan(&n); e != nil {
			t.Fatal(e)
		}
		short, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		if e = Apply(short, db); e != nil {
			t.Fatalf("apply beside an open reader: %v", e)
		}
	})
	t.Run("writer", func(t *testing.T) {
		db, ctx := testDatabase(t)
		if e := apply(ctx, db, plan[:v-1]); e != nil {
			t.Fatal(e)
		}
		writer, e := db.BeginTx(ctx, nil)
		if e != nil {
			t.Fatal(e)
		}
		defer writer.Rollback()
		if _, e = writer.ExecContext(ctx, `LOCK TABLE operation_transitions IN ROW EXCLUSIVE MODE`); e != nil {
			t.Fatal(e)
		}
		short, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		e = Apply(short, db)
		// The binaries report this case by errors.Is(context.DeadlineExceeded).
		if !errors.Is(e, context.DeadlineExceeded) || short.Err() == nil {
			t.Fatalf("apply beside an open writer: %v", e)
		}
		writer.Rollback()
		var applied int64
		var n int
		if e = db.QueryRowContext(ctx, `SELECT (SELECT max(version) FROM schema_migrations),(SELECT count(*) FROM pg_class WHERE relnamespace=current_schema()::regnamespace AND relname IN ('operations_action_status','operations_created','operation_transitions_created'))`).Scan(&applied, &n); e != nil || applied != int64(v-1) || n != 0 {
			t.Fatalf("after timeout applied %d indexes %d %v", applied, n, e)
		}
		if e = Apply(ctx, db); e != nil {
			t.Fatal(e)
		}
	})
}

// The runner accepts any durable schema name and quotes it. The check must
// find the schema by name (a regnamespace cast re-parses it as an identifier)
// and quote it with format('%I') exactly as pg_get_indexdef does, or a fresh
// install in a mixed-case schema fails.
func TestOperationScanIndexesQuotedSchema(t *testing.T) {
	db, ctx := testDatabase(t)
	var base string
	if e := db.QueryRowContext(ctx, `SELECT current_schema()`).Scan(&base); e != nil {
		t.Fatal(e)
	}
	schema := base + " Mixed-Case"
	config, e := pgx.ParseConfig(os.Getenv("AGENTS_CLOUD_TEST_DATABASE_URL"))
	if e != nil {
		t.Fatal(e)
	}
	admin := stdlib.OpenDB(*config)
	defer admin.Close()
	var quoted string
	if e = admin.QueryRowContext(ctx, `SELECT quote_ident($1)`, schema).Scan(&quoted); e != nil {
		t.Fatal(e)
	}
	if _, e = admin.ExecContext(ctx, "CREATE SCHEMA "+quoted); e != nil {
		t.Fatal(e)
	}
	defer admin.ExecContext(context.Background(), "DROP SCHEMA "+quoted+" CASCADE")
	config = config.Copy()
	config.RuntimeParams["search_path"] = quoted
	mixed := stdlib.OpenDB(*config)
	defer mixed.Close()
	if e = Apply(ctx, mixed); e != nil {
		t.Fatalf("apply in %s: %v", quoted, e)
	}
	var n int
	if e = mixed.QueryRowContext(ctx, `SELECT count(*) FROM pg_index i JOIN pg_class c ON c.oid=i.indexrelid WHERE c.relnamespace=(SELECT oid FROM pg_namespace WHERE nspname=current_schema()) AND c.relname IN ('operations_action_status','operations_created','operation_transitions_created') AND i.indisvalid`).Scan(&n); e != nil || n != 3 {
		t.Fatalf("indexes %d %v", n, e)
	}
}
