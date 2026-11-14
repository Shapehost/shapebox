//go:build integration

package migrations

import (
	"errors"
	"testing"
)

func TestVerifyNeverAppliesOrRepairs(t *testing.T) {
	for _, state := range []string{"empty", "current", "missing", "drift", "unknown"} {
		t.Run(state, func(t *testing.T) {
			db, ctx := testDatabase(t)
			if state != "empty" {
				if err := Apply(ctx, db); err != nil {
					t.Fatal(err)
				}
			}
			var mutation string
			switch state {
			case "missing":
				mutation = `DELETE FROM schema_migrations WHERE version=32`
			case "drift":
				mutation = `UPDATE schema_migrations SET name='altered' WHERE version=32`
			case "unknown":
				mutation = `INSERT INTO schema_migrations(version,name,sha256) VALUES(999,'foreign',repeat('a',64))`
			}
			if mutation != "" {
				if _, err := db.ExecContext(ctx, mutation); err != nil {
					t.Fatal(err)
				}
			}
			snapshot := func() string {
				var result string
				err := db.QueryRowContext(ctx, `SELECT COALESCE(string_agg(c.relname,',' ORDER BY c.relname),'') FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=current_schema()`).Scan(&result)
				if err != nil {
					t.Fatal(err)
				}
				return result
			}
			before := snapshot()
			var ledger string
			if state != "empty" {
				if err := db.QueryRowContext(ctx, `SELECT json_agg(s ORDER BY version)::text FROM schema_migrations s`).Scan(&ledger); err != nil {
					t.Fatal(err)
				}
			}
			err := Verify(ctx, db)
			switch state {
			case "current":
				if err != nil {
					t.Fatal(err)
				}
			case "empty", "missing":
				if !errors.Is(err, ErrMissingVersion) {
					t.Fatal(err)
				}
			case "drift":
				if !errors.Is(err, ErrDrift) {
					t.Fatal(err)
				}
			case "unknown":
				if !errors.Is(err, ErrUnknownVersion) {
					t.Fatal(err)
				}
			}
			if snapshot() != before {
				t.Fatal("verification changed schema")
			}
			if state != "empty" {
				var after string
				if err := db.QueryRowContext(ctx, `SELECT json_agg(s ORDER BY version)::text FROM schema_migrations s`).Scan(&after); err != nil || after != ledger {
					t.Fatal("verification mutated ledger", err)
				}
			}
		})
	}
}
