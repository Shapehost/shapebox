package audit

import (
	"context"
	"database/sql"
	"errors"
	"strings"
)

// ErrSchema is a session whose current schema is missing or temporary, so
// the audit tables cannot be named by a schema that a session setting or a
// temporary table cannot redirect (SEC-91).
var ErrSchema = errors.New("audit: session has no permanent current schema for the audit tables")

// schemaQuery resolves the session's current schema and whether it is a
// temporary one. current_schema() never names the implicit pg_temp, but a
// search_path that lists pg_temp (or another session's temporary schema)
// first makes it the creation schema, and then current_schema() names it.
const schemaQuery = `SELECT n.nspname, starts_with(n.nspname,'pg_temp_') OR starts_with(n.nspname,'pg_toast_temp_') FROM pg_catalog.pg_namespace n WHERE n.nspname=current_schema()`

// SessionSchema returns the current schema of a fresh connection of db. The
// control plane calls it once at start, before it serves, and sets it as
// Recorder.Schema, so that a search_path or a temporary table set later in
// a pooled session (for example through SQL injection) cannot change which
// audit_events and audit_chain_head the writer uses.
func SessionSchema(ctx context.Context, db *sql.DB) (string, error) {
	var name string
	var temp bool
	switch err := db.QueryRowContext(ctx, schemaQuery).Scan(&name, &temp); {
	case errors.Is(err, sql.ErrNoRows), err == nil && temp:
		return "", ErrSchema
	case err != nil:
		return "", err
	}
	return name, nil
}

func quoteIdent(s string) string { return `"` + strings.ReplaceAll(s, `"`, `""`) + `"` }

// tables are the schema-qualified, quoted names of the two audit tables.
type tables struct{ events, head string }

func tablesIn(schema string) tables {
	s := quoteIdent(schema) + "."
	return tables{events: s + "audit_events", head: s + "audit_chain_head"}
}
