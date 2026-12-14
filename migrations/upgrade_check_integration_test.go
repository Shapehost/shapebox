//go:build integration

package migrations

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"
	"testing"
)

// smallSlow is the 0080 registration with thresholds a test can cross.
func smallSlow(opsThreshold, transitionsThreshold int64) []SlowMigration {
	s := SlowMigrations()[:1]
	s[0].Tables = []SlowTable{{"operations", opsThreshold}, {"operation_transitions", transitionsThreshold}}
	return s
}

func fillOperations(t *testing.T, ctx context.Context, db *sql.DB, n int) {
	t.Helper()
	conn, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err = conn.ExecContext(ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state)
 SELECT 'op-'||g,'p','a','k'||g,decode(repeat('ab',32),'hex'),'{}' FROM generate_series(1,$1) g`, n); err != nil {
		t.Fatal(err)
	}
	// Flush the insert counters before ANALYZE sets n_live_tup; a delta
	// flushed afterwards would be added on top of ANALYZE's count.
	if _, err = conn.ExecContext(ctx, `SELECT pg_stat_force_next_flush()`); err != nil {
		t.Fatal(err)
	}
	if _, err = conn.ExecContext(ctx, `ANALYZE operations`); err != nil {
		t.Fatal(err)
	}
	if _, err = conn.ExecContext(ctx, `ANALYZE operation_transitions`); err != nil {
		t.Fatal(err)
	}
}

func ledgerCount(t *testing.T, ctx context.Context, db *sql.DB) (n int) {
	t.Helper()
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM schema_migrations`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestUpgradeCheckSlowMigration(t *testing.T) {
	db, ctx := testDatabase(t)
	plan := migrationPlan()
	v := int64(operationScanIndexesVersion)
	if err := apply(ctx, db, plan[:v-1]); err != nil {
		t.Fatal(err)
	}
	fillOperations(t, ctx, db, 500)

	// Below threshold: 0080 pending, nothing to pre-build.
	r, err := upgradeCheck(ctx, db, plan, smallSlow(1000, 1000))
	if err != nil {
		t.Fatal(err)
	}
	if r.AppliedVersion != v-1 || r.EmbeddedVersion != int64(len(plan)) || len(r.Pending) != len(plan)-int(v-1) || r.Pending[0].Version != v || r.Pending[0].Name != "operation_scan_indexes" {
		t.Fatalf("pending %+v", r)
	}
	if len(r.SlowMigrations) != 1 || r.PrebuildRecommended || r.SlowMigrations[0].PrebuildRecommended || len(r.SlowMigrations[0].Statements) != 0 {
		t.Fatalf("below threshold %+v", r)
	}
	s := r.SlowMigrations[0]
	if s.Version != v || s.Tables[0].Name != "operations" || s.Tables[0].EstimatedRows != 500 || s.Tables[0].OverThreshold || s.Tables[1].EstimatedRows != 0 || !strings.Contains(s.Advice, "below the threshold") {
		t.Fatalf("below threshold %+v", s)
	}
	for _, ix := range s.Indexes {
		if ix.State != "absent" {
			t.Fatalf("index %+v", ix)
		}
	}

	// Above threshold (operations only): every documented statement, in order.
	r, err = upgradeCheck(ctx, db, plan, smallSlow(499, 1000))
	if err != nil {
		t.Fatal(err)
	}
	s = r.SlowMigrations[0]
	want := []string{}
	for _, ix := range SlowMigrations()[0].Indexes {
		want = append(want, ix.Statement)
	}
	if !r.PrebuildRecommended || !s.PrebuildRecommended || !s.Tables[0].OverThreshold || s.Tables[1].OverThreshold || !slices.Equal(s.Statements, want) || !strings.Contains(s.Advice, "exceed") {
		t.Fatalf("above threshold %+v", s)
	}
	// The default registry (2M/10M) is far above this fixture.
	if r, err = UpgradeCheck(ctx, db); err != nil || r.PrebuildRecommended {
		t.Fatalf("default registry %+v %v", r, err)
	}

	// Estimates come from catalog statistics, not a count. A planner estimate
	// of 25M transitions (the measured 24 s case) crosses the default
	// threshold with an empty table; a never-analyzed table (reltuples -1)
	// falls back to n_live_tup.
	if _, err = db.ExecContext(ctx, `UPDATE pg_class SET reltuples=25e6 WHERE oid='operation_transitions'::regclass;
 UPDATE pg_class SET reltuples=-1 WHERE oid='operations'::regclass`); err != nil {
		t.Fatal(err)
	}
	r, err = UpgradeCheck(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	s = r.SlowMigrations[0]
	if !r.PrebuildRecommended || s.Tables[1].EstimatedRows != 25_000_000 || !s.Tables[1].OverThreshold || s.Tables[0].EstimatedRows != 500 || s.Tables[0].OverThreshold || !slices.Equal(s.Statements, want) {
		t.Fatalf("estimates %+v", s)
	}
	// Never analyzed and its activity counters lost (crash recovery or a
	// stats reset): n_live_tup is 0 whatever the size. No estimate is not
	// "empty": pre-building is recommended, with an ANALYZE hint.
	if _, err = db.ExecContext(ctx, `UPDATE pg_class SET reltuples=-1 WHERE oid IN ('operations'::regclass,'operation_transitions'::regclass);
 SELECT pg_stat_reset_single_table_counters('operations'::regclass)`); err != nil {
		t.Fatal(err)
	}
	r, err = UpgradeCheck(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	s = r.SlowMigrations[0]
	if !r.PrebuildRecommended || s.Tables[0].EstimatedRows != -1 || s.Tables[0].OverThreshold || s.Tables[1].EstimatedRows != 0 || !slices.Equal(s.Statements, want) || !strings.Contains(s.Advice, "no row estimate for operations (") || !strings.Contains(s.Advice, "ANALYZE") {
		t.Fatalf("no estimate %+v", s)
	}
	if _, err = db.ExecContext(ctx, `ANALYZE operations; ANALYZE operation_transitions`); err != nil {
		t.Fatal(err)
	}

	// The documented statements, run as an operator would; then the check
	// reports them pre-built and needs nothing.
	for _, st := range want {
		if _, err = db.ExecContext(ctx, st); err != nil {
			t.Fatal(err)
		}
	}
	r, err = upgradeCheck(ctx, db, plan, smallSlow(1, 1))
	if err != nil {
		t.Fatal(err)
	}
	s = r.SlowMigrations[0]
	if r.PrebuildRecommended || s.PrebuildRecommended || len(s.Statements) != 0 || !strings.Contains(s.Advice, "pre-built") {
		t.Fatalf("prebuilt %+v", s)
	}
	for _, ix := range s.Indexes {
		if ix.State != "prebuilt" {
			t.Fatalf("index %+v", ix)
		}
	}

	// A differing index: the check predicts the migration's refusal.
	if _, err = db.ExecContext(ctx, `DROP INDEX operations_created; CREATE INDEX operations_created ON operations(id, created_at)`); err != nil {
		t.Fatal(err)
	}
	r, err = upgradeCheck(ctx, db, plan, smallSlow(1_000_000, 1_000_000))
	if err != nil {
		t.Fatal(err)
	}
	s = r.SlowMigrations[0]
	if !r.PrebuildRecommended || s.Indexes[1].State != "invalid_or_differs" || s.Indexes[0].State != "prebuilt" || len(s.Statements) != 0 || !strings.Contains(s.Advice, "manual review") || !strings.Contains(s.Advice, "42P07") {
		t.Fatalf("differs %+v", s)
	}
	if e := Apply(ctx, db); e == nil || !strings.Contains(e.Error(), "differs from migration 0080") {
		t.Fatalf("migration accepted what the check refused: %v", e)
	}

	// An invalid index with the right definition (an interrupted
	// CONCURRENTLY build) is refused by the migration, so reported too.
	if _, err = db.ExecContext(ctx, `DROP INDEX operations_created; CREATE INDEX operations_created ON operations(created_at, id);
 UPDATE pg_index SET indisvalid=false WHERE indexrelid='operations_created'::regclass`); err != nil {
		t.Fatal(err)
	}
	r, err = upgradeCheck(ctx, db, plan, smallSlow(1_000_000, 1_000_000))
	if err != nil {
		t.Fatal(err)
	}
	if s = r.SlowMigrations[0]; !r.PrebuildRecommended || s.Indexes[1].State != "invalid_or_differs" || !slices.Equal(s.Statements, []string{"DROP INDEX CONCURRENTLY operations_created;", want[1]}) {
		t.Fatalf("invalid %+v", s)
	}
	if e := Apply(ctx, db); e == nil || !strings.Contains(e.Error(), "differs from migration 0080") {
		t.Fatalf("migration accepted an invalid index: %v", e)
	}

	// The interrupted prebuild, an absent index and a conflicting object
	// need one manual review. Do not mix repair commands into the refusal.
	if _, err = db.ExecContext(ctx, `DROP INDEX operations_action_status;
 DROP INDEX operation_transitions_created;
 CREATE UNIQUE INDEX operation_transitions_created ON operations(id)`); err != nil {
		t.Fatal(err)
	}
	r, err = upgradeCheck(ctx, db, plan, smallSlow(1, 1))
	if err != nil {
		t.Fatal(err)
	}
	s = r.SlowMigrations[0]
	if !r.PrebuildRecommended || !s.PrebuildRecommended || len(s.Statements) != 0 ||
		!strings.Contains(s.Advice, "manual review") || !strings.Contains(s.Advice, "operation_transitions_created") {
		t.Fatalf("mixed conflicts %+v", s)
	}

	// The check is read-only: the ledger and indexes are unchanged by it.
	if n := ledgerCount(t, ctx, db); n != int(v-1) {
		t.Fatalf("ledger %d", n)
	}

	// 0080 applied: nothing to say.
	if _, err = db.ExecContext(ctx, `DROP INDEX operations_created, operation_transitions_created`); err != nil {
		t.Fatal(err)
	}
	if err = Apply(ctx, db); err != nil {
		t.Fatal(err)
	}
	r, err = upgradeCheck(ctx, db, plan, smallSlow(1, 1))
	if err != nil {
		t.Fatal(err)
	}
	if r.AppliedVersion != int64(len(plan)) || len(r.Pending) != 0 || len(r.SlowMigrations) != 0 || r.PrebuildRecommended {
		t.Fatalf("applied %+v", r)
	}
}

func TestUpgradeCheckLedger(t *testing.T) {
	db, ctx := testDatabase(t)
	// Fresh schema: everything pending; tables created by pending migrations
	// count as empty.
	r, err := upgradeCheck(ctx, db, migrationPlan(), smallSlow(0, 0))
	if err != nil {
		t.Fatal(err)
	}
	if r.AppliedVersion != 0 || len(r.Pending) != len(migrationPlan()) || len(r.SlowMigrations) != 1 || r.PrebuildRecommended || r.SlowMigrations[0].Tables[1].EstimatedRows != 0 {
		t.Fatalf("fresh %+v", r)
	}
	var exists bool
	if err = db.QueryRowContext(ctx, `SELECT to_regclass('schema_migrations') IS NOT NULL`).Scan(&exists); err != nil || exists {
		t.Fatalf("check created the ledger: %v %v", exists, err)
	}
	plan := migrationPlan()
	if err = apply(ctx, db, plan[:3]); err != nil {
		t.Fatal(err)
	}
	// A newer database than this binary: refused, as Apply would.
	if _, err = upgradeCheck(ctx, db, plan[:2], nil); !errors.Is(err, ErrUnknownVersion) {
		t.Fatalf("unknown %v", err)
	}
	if _, err = db.ExecContext(ctx, `UPDATE schema_migrations SET name='renamed' WHERE version=3`); err != nil {
		t.Fatal(err)
	}
	if _, err = upgradeCheck(ctx, db, plan, nil); !errors.Is(err, ErrDrift) {
		t.Fatalf("name drift %v", err)
	}
	if _, err = db.ExecContext(ctx, `UPDATE schema_migrations SET sha256=repeat('0',64) WHERE version=2`); err != nil {
		t.Fatal(err)
	}
	if _, err = upgradeCheck(ctx, db, plan, nil); !errors.Is(err, ErrDrift) {
		t.Fatalf("drift %v", err)
	}
	// A gap in the ledger is drift too, as Apply would refuse it.
	if _, err = db.ExecContext(ctx, `UPDATE schema_migrations SET sha256=CASE version WHEN 2 THEN $1 ELSE sha256 END, name=CASE version WHEN 3 THEN $2 ELSE name END`, plan[1].checksum, plan[2].name); err != nil {
		t.Fatal(err)
	}
	if _, err = upgradeCheck(ctx, db, plan, nil); err != nil {
		t.Fatalf("repaired ledger %v", err)
	}
	if _, err = db.ExecContext(ctx, `DELETE FROM schema_migrations WHERE version=2`); err != nil {
		t.Fatal(err)
	}
	if _, err = upgradeCheck(ctx, db, plan, nil); !errors.Is(err, ErrDrift) {
		t.Fatalf("gap %v", err)
	}
}
