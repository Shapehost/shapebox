package migrations

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

// SlowMigration registers a migration whose build time grows with table size.
// Every pending migration shares the runner's single 30-second transaction
// (maxApplyDuration), so a large table can push the upgrade past that ceiling.
// UpgradeCheck reports, for each registered migration that is still pending,
// the estimated row counts and whether the operator should pre-build its
// indexes CONCURRENTLY with the statements from docs/operator/upgrade.md.
type SlowMigration struct {
	Version int64
	// Doc is the operator runbook section with the measurements.
	Doc     string
	Tables  []SlowTable
	Indexes []PrebuildIndex
}

// SlowTable is a table whose size drives the migration's duration.
// RowThreshold is the estimated row count above which pre-building is advised.
type SlowTable struct {
	Name         string
	RowThreshold int64
}

// PrebuildIndex is one index the migration builds and accepts pre-built if it
// is valid and its definition matches Columns exactly. Statement is the exact
// CONCURRENTLY statement documented in docs/operator/upgrade.md.
type PrebuildIndex struct {
	Name, Table, Columns, Statement string
}

// SlowMigrations is the registry. Migration 0080 (OPS-14/OPS-17): the
// operation_transitions build dominates (13 s of 24 s cold at 25M transitions
// and 5M operations on the lab host). Thresholds keep that 1:5 ratio.
func SlowMigrations() []SlowMigration {
	return []SlowMigration{{
		Version: 80,
		Doc:     "docs/operator/upgrade.md#control-plane (migration 0080)",
		Tables: []SlowTable{
			{Name: "operations", RowThreshold: 2_000_000},
			{Name: "operation_transitions", RowThreshold: 10_000_000},
		},
		Indexes: []PrebuildIndex{
			{"operations_action_status", "operations", "action, status", "CREATE INDEX CONCURRENTLY operations_action_status ON operations(action, status);"},
			{"operations_created", "operations", "created_at, id", "CREATE INDEX CONCURRENTLY operations_created ON operations(created_at, id);"},
			{"operation_transitions_created", "operation_transitions", "created_at, operation_id, transition_key", "CREATE INDEX CONCURRENTLY operation_transitions_created ON operation_transitions(created_at, operation_id, transition_key);"},
		},
	}}
}

// UpgradeReport is the read-only preflight result. It names tables and
// indexes only; it never contains row data or connection details.
type UpgradeReport struct {
	Schema          string                `json:"schema"`
	AppliedVersion  int64                 `json:"applied_version"`
	EmbeddedVersion int64                 `json:"embedded_version"`
	Pending         []Identity            `json:"pending_migrations"`
	SlowMigrations  []SlowMigrationReport `json:"slow_migrations"`
	// PrebuildRecommended is true when any pending slow migration recommends
	// pre-building, or has an index that would make it refuse.
	PrebuildRecommended bool `json:"prebuild_recommended"`
}

type SlowMigrationReport struct {
	Version             int64         `json:"version"`
	Name                string        `json:"name"`
	Doc                 string        `json:"doc"`
	Tables              []TableReport `json:"tables"`
	Indexes             []IndexReport `json:"indexes"`
	PrebuildRecommended bool          `json:"prebuild_recommended"`
	Advice              string        `json:"advice"`
	// Statements are the CONCURRENTLY statements still to run, in order.
	Statements []string `json:"statements,omitempty"`
}

type TableReport struct {
	Name string `json:"name"`
	// EstimatedRows is the larger of pg_class.reltuples (planner estimate,
	// -1 before the first VACUUM/ANALYZE) and pg_stat_user_tables.n_live_tup.
	// Neither scans the table. -1 means no estimate exists for a non-empty
	// table (never analyzed, activity statistics lost); pre-building is then
	// recommended. 0 for a table a pending migration has yet to create.
	EstimatedRows int64 `json:"estimated_rows"`
	RowThreshold  int64 `json:"row_threshold"`
	OverThreshold bool  `json:"over_threshold"`
}

// IndexReport.State is "absent", "prebuilt" (valid and exactly as the
// migration defines it; the migration will skip it) or "invalid_or_differs"
// (the migration would refuse with SQLSTATE 42P07).
type IndexReport struct {
	Name  string `json:"name"`
	State string `json:"state"`
}

// UpgradeCheck reads the ledger, table estimates and index catalog in one
// read-only REPEATABLE READ snapshot. It never creates, applies or repairs
// anything. It refuses a database with unknown or drifted versions, as Apply
// would. Caller owns trusted search_path.
func UpgradeCheck(ctx context.Context, db *sql.DB) (UpgradeReport, error) {
	return upgradeCheck(ctx, db, migrationPlan(), SlowMigrations())
}

func upgradeCheck(ctx context.Context, db *sql.DB, plan []migration, slow []SlowMigration) (UpgradeReport, error) {
	var r UpgradeReport
	if db == nil {
		return r, errors.New("nil migration database")
	}
	r.EmbeddedVersion = int64(len(plan))
	ctx, cancel := context.WithTimeout(ctx, maxApplyDuration)
	defer cancel()
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return r, err
	}
	defer tx.Rollback()
	if err = tx.QueryRowContext(ctx, `SELECT current_schema()`).Scan(&r.Schema); err != nil {
		return r, err
	}
	if r.Schema == "" || strings.HasPrefix(r.Schema, "pg_") {
		return r, errors.New("migration schema must be a durable user schema")
	}
	if _, err = tx.ExecContext(ctx, `SELECT set_config('search_path',quote_ident($1)||', pg_temp',true)`, r.Schema); err != nil {
		return r, err
	}
	var exists bool
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=$1 AND c.relname='schema_migrations' AND c.relkind='r')`, r.Schema).Scan(&exists); err != nil {
		return r, err
	}
	if exists {
		rows, err := tx.QueryContext(ctx, `SELECT version,name,sha256 FROM schema_migrations ORDER BY version`)
		if err != nil {
			return r, err
		}
		for rows.Next() {
			var version int64
			var name, hash string
			if err = rows.Scan(&version, &name, &hash); err != nil {
				rows.Close()
				return r, err
			}
			if version < 1 || version > int64(len(plan)) {
				rows.Close()
				return r, fmt.Errorf("version %d: %w", version, ErrUnknownVersion)
			}
			if m := plan[version-1]; version != r.AppliedVersion+1 || name != m.name || hash != m.checksum {
				rows.Close()
				return r, fmt.Errorf("version %d: %w", version, ErrDrift)
			}
			r.AppliedVersion = version
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return r, err
		}
	}
	r.Pending = []Identity{}
	r.SlowMigrations = []SlowMigrationReport{}
	for _, m := range plan[r.AppliedVersion:] {
		r.Pending = append(r.Pending, Identity{Version: m.version, Name: m.name, SHA256: m.checksum})
	}
	for _, s := range slow {
		if s.Version <= r.AppliedVersion || s.Version > int64(len(plan)) {
			continue
		}
		rep := SlowMigrationReport{Version: s.Version, Name: plan[s.Version-1].name, Doc: s.Doc, Tables: []TableReport{}, Indexes: []IndexReport{}}
		over := false
		var unknown []string
		for _, t := range s.Tables {
			tr := TableReport{Name: t.Name, EstimatedRows: -1, RowThreshold: t.RowThreshold}
			// reltuples is the planner's estimate: no table scan. A table that
			// does not exist yet (created by another pending migration) is empty.
			// A never-analyzed table (reltuples -1) whose activity counters
			// were lost (crash recovery, stats reset) shows n_live_tup 0 at
			// any size; pg_relation_size (no scan) tells it from an empty one.
			var est sql.NullFloat64
			var live sql.NullInt64
			var bytes int64
			if err = tx.QueryRowContext(ctx, `SELECT c.reltuples::float8, s.n_live_tup, pg_relation_size(c.oid) FROM pg_class c
 JOIN pg_namespace n ON n.oid=c.relnamespace LEFT JOIN pg_stat_user_tables s ON s.relid=c.oid
 WHERE n.nspname=$1 AND c.relname=$2 AND c.relkind IN ('r','p')`, r.Schema, t.Name).Scan(&est, &live, &bytes); errors.Is(err, sql.ErrNoRows) {
				tr.EstimatedRows = 0
			} else if err != nil {
				return r, err
			} else {
				if est.Valid && est.Float64 >= 0 {
					tr.EstimatedRows = int64(est.Float64)
				}
				if live.Valid && live.Int64 > tr.EstimatedRows {
					tr.EstimatedRows = live.Int64
				}
				if tr.EstimatedRows <= 0 && bytes > 0 && !(est.Valid && est.Float64 >= 0) {
					tr.EstimatedRows = -1
					unknown = append(unknown, t.Name)
				}
			}
			tr.OverThreshold = tr.EstimatedRows > t.RowThreshold
			over = over || tr.OverThreshold
			rep.Tables = append(rep.Tables, tr)
		}
		var absent, bad []string
		for _, ix := range s.Indexes {
			var state string
			// Same acceptance as the migration's own check (0080): valid, ready,
			// live and pg_get_indexdef equal to the exact definition.
			if err = tx.QueryRowContext(ctx, `SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM pg_class c WHERE c.relname=$2 AND c.relnamespace=(SELECT oid FROM pg_namespace WHERE nspname=$1)) THEN 'absent'
 WHEN EXISTS(SELECT 1 FROM pg_index i JOIN pg_class c ON c.oid=i.indexrelid WHERE c.relname=$2 AND c.relnamespace=(SELECT oid FROM pg_namespace WHERE nspname=$1)
   AND i.indisvalid AND i.indisready AND i.indislive
   AND pg_get_indexdef(i.indexrelid)=format('CREATE INDEX %I ON %I.%I USING btree (%s)',$2::text,$1::text,$3::text,$4::text)) THEN 'prebuilt'
 ELSE 'invalid_or_differs' END`, r.Schema, ix.Name, ix.Table, ix.Columns).Scan(&state); err != nil {
				return r, err
			}
			rep.Indexes = append(rep.Indexes, IndexReport{Name: ix.Name, State: state})
			switch state {
			case "absent":
				absent = append(absent, ix.Statement)
			case "invalid_or_differs":
				bad = append(bad, ix.Name)
				absent = append(absent, fmt.Sprintf("DROP INDEX CONCURRENTLY %s;", ix.Name), ix.Statement)
			}
		}
		switch {
		case len(bad) > 0:
			rep.PrebuildRecommended = true
			rep.Statements = absent
			rep.Advice = fmt.Sprintf("migration %04d would refuse (SQLSTATE 42P07): index %s is invalid or differs; drop and rebuild it with the statements below, as the table owner in schema %s", s.Version, strings.Join(bad, ", "), r.Schema)
		case len(absent) == 0:
			rep.Advice = fmt.Sprintf("all indexes of migration %04d are pre-built and valid; the migration will skip them", s.Version)
		case len(unknown) > 0:
			// Fail safe: a CONCURRENTLY build is harmless on a small table.
			rep.PrebuildRecommended = true
			rep.Statements = absent
			rep.Advice = fmt.Sprintf("no row estimate for %s (never analyzed and no activity statistics): run ANALYZE on it and check again, or pre-build the indexes with the statements below while the current release runs, as the table owner in schema %s, before migration %04d runs", strings.Join(unknown, ", "), r.Schema, s.Version)
		case over:
			rep.PrebuildRecommended = true
			rep.Statements = absent
			rep.Advice = fmt.Sprintf("tables exceed the threshold: pre-build the indexes with the statements below while the current release runs, as the table owner in schema %s, before migration %04d runs", r.Schema, s.Version)
		default:
			rep.Advice = fmt.Sprintf("tables are below the threshold; migration %04d is expected to fit its transaction ceiling", s.Version)
		}
		r.PrebuildRecommended = r.PrebuildRecommended || rep.PrebuildRecommended
		r.SlowMigrations = append(r.SlowMigrations, rep)
	}
	return r, tx.Commit()
}
