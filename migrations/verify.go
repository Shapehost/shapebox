package migrations

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

var ErrMissingVersion = errors.New("database migrations are incomplete")

// Verify reads the complete migration ledger in a read-only snapshot. It never
// creates a schema, applies DDL, or repairs drift. Caller owns trusted search_path.
func Verify(ctx context.Context, db *sql.DB) error {
	if db == nil {
		return errors.New("nil migration database")
	}
	plan := migrationPlan()
	for i, m := range plan {
		if m.version != int64(i+1) || m.name == "" || m.checksum != fmt.Sprintf("%x", sha256.Sum256([]byte(m.sql))) {
			return ErrDrift
		}
	}
	ctx, cancel := context.WithTimeout(ctx, maxApplyDuration)
	defer cancel()
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := verifyLedger(ctx, tx, plan); err != nil {
		return err
	}
	return tx.Commit()
}

// LockUpgradeSchema verifies the current ledger and pins it against the
// migration runner and its floor updates until the caller finishes tx.
// Take this shared lock before any application row locks. A waiter must
// read a fresh snapshot after acquiring it, so require READ COMMITTED.
// As in Verify, only the selected schema is visible for the rest of tx.
func LockUpgradeSchema(ctx context.Context, tx *sql.Tx) error {
	var isolation string
	if err := tx.QueryRowContext(ctx, "SHOW transaction_isolation").Scan(&isolation); err != nil {
		return err
	}
	if isolation != "read committed" {
		return errors.New("upgrade assessment requires read committed")
	}
	if _, err := tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock_shared($1)", advisoryKey); err != nil {
		return err
	}
	return verifyLedger(ctx, tx, migrationPlan())
}

func verifyLedger(ctx context.Context, tx *sql.Tx, plan []migration) error {
	var err error
	var schema string
	if err = tx.QueryRowContext(ctx, `SELECT current_schema()`).Scan(&schema); err != nil {
		return err
	}
	if strings.HasPrefix(schema, "pg_") {
		return errors.New("migration schema must be a durable user schema")
	}
	if _, err = tx.ExecContext(ctx, `SELECT set_config('search_path',quote_ident($1)||', pg_temp',true)`, schema); err != nil {
		return err
	}
	var exists bool
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=$1 AND c.relname='schema_migrations' AND c.relkind='r')`, schema).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return ErrMissingVersion
	}
	rows, err := tx.QueryContext(ctx, `SELECT version,name,sha256 FROM schema_migrations ORDER BY version`)
	if err != nil {
		return err
	}
	defer rows.Close()
	seen := 0
	for rows.Next() {
		var version int64
		var name, hash string
		if err = rows.Scan(&version, &name, &hash); err != nil {
			return err
		}
		if version < 1 || version > int64(len(plan)) {
			return ErrUnknownVersion
		}
		m := plan[version-1]
		if name != m.name || hash != m.checksum {
			return ErrDrift
		}
		if version != int64(seen+1) {
			return ErrMissingVersion
		}
		seen++
	}
	if err = rows.Err(); err != nil {
		return err
	}
	if seen != len(plan) {
		return ErrMissingVersion
	}
	if err = rows.Close(); err != nil {
		return err
	}
	return nil
}
