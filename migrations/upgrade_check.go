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
// is valid and its definition matches Columns and Predicate exactly. Statement is the exact
// CONCURRENTLY statement documented in docs/operator/upgrade.md.
type PrebuildIndex struct {
	Name, Table, Columns, Statement string
	// Predicate is the optional WHERE clause as rendered by pg_get_indexdef,
	// including the leading space.
	Predicate string
}

// SlowMigrations is the registry. Migration 0080 (OPS-14/OPS-17): the
// operation_transitions build dominates (13 s of 24 s cold at 25M transitions
// and 5M operations on the lab host). Thresholds keep that 1:5 ratio.
func SlowMigrations() []SlowMigration {
	const outboxTable = "outbox_events"
	return []SlowMigration{{
		Version: 80,
		Doc:     "docs/operator/upgrade.md#control-plane (migration 0080)",
		Tables: []SlowTable{
			{Name: "operations", RowThreshold: 2_000_000},
			{Name: "operation_transitions", RowThreshold: 10_000_000},
		},
		Indexes: []PrebuildIndex{
			{"operations_action_status", "operations", "action, status", "CREATE INDEX CONCURRENTLY operations_action_status ON operations(action, status);", ""},
			{"operations_created", "operations", "created_at, id", "CREATE INDEX CONCURRENTLY operations_created ON operations(created_at, id);", ""},
			{"operation_transitions_created", "operation_transitions", "created_at, operation_id, transition_key", "CREATE INDEX CONCURRENTLY operation_transitions_created ON operation_transitions(created_at, operation_id, transition_key);", ""},
		},
	}, {
		// 0101 scans all outbox rows to build the partial index. Recommend
		// prebuilding conservatively based on the total table estimate.
		Version: 101,
		Doc:     "docs/operator/upgrade.md#runtime-event-age-index-0101 (migration 0101)",
		Tables:  []SlowTable{{Name: outboxTable, RowThreshold: 1_000_000}},
		Indexes: []PrebuildIndex{{
			Name: "outbox_runtime_age", Table: outboxTable, Columns: "created_at",
			Statement: "CREATE INDEX CONCURRENTLY outbox_runtime_age ON outbox_events(created_at) WHERE event_type = 'machine.runtime_observed';",
			Predicate: " WHERE (event_type = 'machine.runtime_observed'::text)",
		}},
	}, {
		Version: 111,
		Doc:     "docs/operator/upgrade.md#publication-restore-history-0111 (migration 0111)",
		Tables:  []SlowTable{{Name: "publication_restore_references", RowThreshold: 1_000_000}},
		Indexes: []PrebuildIndex{{
			Name: "publication_restore_history", Table: "publication_restore_references", Columns: "project_id, created_at, operation_id",
			Statement: "CREATE INDEX CONCURRENTLY publication_restore_history ON publication_restore_references(project_id, created_at, operation_id);",
		}},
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
	// A conflicting definition needs manual review and suppresses this list.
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
// read-only REPEATABLE READ snapshot. It rechecks proposed repairs against
// the live catalog after committing. It never creates, applies or repairs
// anything. It refuses a database with unknown or drifted versions, as Apply
// would. Caller owns trusted search_path.
func UpgradeCheck(ctx context.Context, db *sql.DB) (UpgradeReport, error) {
	report, err := upgradeCheck(ctx, db, migrationPlan(), SlowMigrations())
	if err != nil {
		return UpgradeReport{}, err
	}
	return report, nil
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
	var repairs []prebuildRepair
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
		var statements, invalid, conflicts, busy []string
		var candidates []prebuildRepair
		for _, ix := range s.Indexes {
			oid, state, err := prebuildState(ctx, tx, r.Schema, ix)
			if err != nil {
				return r, err
			}
			switch state {
			case "absent":
				statements = append(statements, ix.Statement)
			case "conflict":
				conflicts = append(conflicts, ix.Name)
				state = "invalid_or_differs"
			case "busy":
				busy = append(busy, ix.Name)
				state = "invalid_or_differs"
			case "invalid":
				invalid = append(invalid, ix.Name)
				candidates = append(candidates, prebuildRepair{len(r.SlowMigrations), oid, ix})
				statements = append(statements, fmt.Sprintf("DROP INDEX CONCURRENTLY %s;", ix.Name), ix.Statement)
				state = "invalid_or_differs"
			}
			rep.Indexes = append(rep.Indexes, IndexReport{Name: ix.Name, State: state})
		}
		switch {
		case len(conflicts) > 0:
			rep.PrebuildRecommended = true
			rep.Advice = fmt.Sprintf("migration %04d would refuse (SQLSTATE 42P07): conflicting object(s) %s in schema %s require manual review of ownership, definition and dependencies before retrying upgrade-check", s.Version, strings.Join(conflicts, ", "), r.Schema)
		case len(busy) > 0:
			rep.PrebuildRecommended = true
			rep.Advice = fmt.Sprintf("migration %04d: an index build or table maintenance may be in progress for %s in schema %s. Wait for it to finish and repeat upgrade-check before any repair", s.Version, strings.Join(busy, ", "), r.Schema)
		case len(invalid) > 0:
			repairs = append(repairs, candidates...)
			rep.PrebuildRecommended = true
			rep.Statements = statements
			rep.Advice = fmt.Sprintf("migration %04d would refuse (SQLSTATE 42P07): invalid prebuild(s) %s in schema %s. Confirm no build is active and the definitions still match before rebuilding as the table owner", s.Version, strings.Join(invalid, ", "), r.Schema)
		case len(statements) == 0:
			rep.Advice = fmt.Sprintf("all indexes of migration %04d are pre-built and valid; the migration will skip them", s.Version)
		case len(unknown) > 0:
			// Fail safe: a CONCURRENTLY build is harmless on a small table.
			rep.PrebuildRecommended = true
			rep.Statements = statements
			rep.Advice = fmt.Sprintf("no row estimate for %s (never analyzed and no activity statistics): run ANALYZE on it and check again, or pre-build the indexes with the statements below while the current release runs, as the table owner in schema %s, before migration %04d runs", strings.Join(unknown, ", "), r.Schema, s.Version)
		case over:
			rep.PrebuildRecommended = true
			rep.Statements = statements
			rep.Advice = fmt.Sprintf("tables exceed the threshold: pre-build the indexes with the statements below while the current release runs, as the table owner in schema %s, before migration %04d runs", r.Schema, s.Version)
		default:
			rep.Advice = fmt.Sprintf("tables are below the threshold; migration %04d is expected to fit its transaction ceiling", s.Version)
		}
		r.PrebuildRecommended = r.PrebuildRecommended || rep.PrebuildRecommended
		r.SlowMigrations = append(r.SlowMigrations, rep)
	}
	if err := tx.Commit(); err != nil {
		return UpgradeReport{}, err
	}
	if err := r.confirmPrebuildRepairs(ctx, db, repairs); err != nil {
		return UpgradeReport{}, err
	}
	return r, nil
}

type prebuildRepair struct {
	report int
	oid    int64
	index  PrebuildIndex
}

// pg_locks is live. A build may have committed between the repeatable-read
// catalog snapshot and the lock lookup. Recheck the exact index in a new
// snapshot before returning any DROP advice. This cannot protect against
// changes after the check, so the operator still confirms before acting.
func (r *UpgradeReport) confirmPrebuildRepairs(ctx context.Context, db *sql.DB, repairs []prebuildRepair) error {
	for _, p := range repairs {
		oid, state, err := prebuildState(ctx, db, r.Schema, p.index)
		if err != nil {
			return err
		}
		if oid != p.oid || state != "invalid" {
			rep := &r.SlowMigrations[p.report]
			rep.Statements = nil
			rep.Advice = fmt.Sprintf("migration %04d: index %s changed during preflight. Repeat upgrade-check before any repair", rep.Version, p.index.Name)
		}
	}
	return nil
}

// A name alone does not establish ownership. A conflicting object
// could enforce uniqueness or belong to an unrelated table. Only
// an exact, invalid prebuild is eligible for rebuild advice.
// CREATE INDEX CONCURRENTLY holds a ShareUpdateExclusiveLock
// on the table while its new index still appears invalid.
// Other maintenance can hold that lock too. Defer advice in
// either case, even if progress details are hidden from this role.
func prebuildState(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, schema string, ix PrebuildIndex) (int64, string, error) {
	var state string
	var oid int64
	err := q.QueryRowContext(ctx, `SELECT c.oid, CASE
 WHEN pg_catalog.pg_get_indexdef(i.indexrelid) IS DISTINCT FROM pg_catalog.format('CREATE INDEX %I ON %I.%I USING btree (%s)%s',$2::text,$1::text,$3::text,$4::text,$5::text) THEN 'conflict'
 WHEN i.indisvalid AND i.indisready AND i.indislive THEN 'prebuilt'
 WHEN NOT i.indisvalid AND i.indislive AND EXISTS (
   SELECT 1 FROM pg_catalog.pg_locks l
   WHERE l.locktype='relation' AND l.relation=i.indrelid AND l.granted
     AND l.database=(SELECT oid FROM pg_catalog.pg_database WHERE datname=pg_catalog.current_database())
     AND l.mode='ShareUpdateExclusiveLock') THEN 'busy'
 WHEN NOT i.indisvalid AND i.indislive THEN 'invalid'
 ELSE 'conflict' END
 FROM pg_catalog.pg_class c LEFT JOIN pg_catalog.pg_index i ON i.indexrelid=c.oid
 WHERE c.relname=$2 AND c.relnamespace=(SELECT oid FROM pg_catalog.pg_namespace WHERE nspname=$1)`,
		schema, ix.Name, ix.Table, ix.Columns, ix.Predicate).Scan(&oid, &state)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, "absent", nil
	}
	return oid, state, err
}
