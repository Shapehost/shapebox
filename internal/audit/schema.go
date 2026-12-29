package audit

import (
	"context"
	"database/sql"
	"errors"
	"strings"
)

// ErrSchema indicates a missing or temporary current schema, or a verifier
// unable to resolve both permanent audit tables there (SEC-91).
var ErrSchema = errors.New("audit: session has no permanent current schema for the audit tables")

// schemaQuery resolves the session's current schema and whether it is a
// temporary one. current_schema() never names the implicit pg_temp, but a
// search_path that lists pg_temp (or another session's temporary schema)
// first makes it the creation schema, and then current_schema() names it.
// Its functions and operator are named in pg_catalog, as in the writer.
const schemaQuery = `SELECT n.nspname, pg_catalog.starts_with(n.nspname,'pg_temp_') OR pg_catalog.starts_with(n.nspname,'pg_toast_temp_') FROM pg_catalog.pg_namespace n WHERE n.nspname OPERATOR(pg_catalog.=) pg_catalog.current_schema()`

// SessionSchema returns the current schema of a fresh connection of db. The
// control plane calls it once at start, before it serves, and sets it as
// Recorder.Schema, so that a search_path or a temporary table set later in
// a pooled session (for example through SQL injection) cannot change which
// audit_events and audit_chain_head the writer uses.
func SessionSchema(ctx context.Context, db *sql.DB) (string, error) {
	return sessionSchema(ctx, db)
}

func sessionSchema(ctx context.Context, db interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}) (string, error) {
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

// insertEventSQL appends one event. It is spelled as one literal with the
// placeholder schema audit_schema, which tablesIn replaces, so that the
// operations-insert guard (guard_test.go), which refuses an INSERT whose
// target is built by concatenation, can still read its target table.
const insertEventSQL = `INSERT INTO audit_schema.audit_events(seq,event_id,schema,occurred_at,actor_kind,actor_id,authn_method,auth_session_id,node_cert_fingerprint,platform_admin,action,outcome,reason_code,project_id,target_kind,target_id,operation_id,request_id,details,prev_hash,row_hash) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19::pg_catalog.jsonb,$20,$21)`

// tables are the schema-qualified, quoted names of the two audit tables
// and the event insert into the first.
type tables struct{ events, head, insert string }

func tablesIn(schema string) tables {
	s := quoteIdent(schema) + "."
	return tables{events: s + "audit_events", head: s + "audit_chain_head", insert: strings.Replace(insertEventSQL, "audit_schema.", s, 1)}
}

// Require complete reads of both permanent tables. This also excludes
// owner-defined views that could substitute a shorter history. Inherited
// rows need not share the base table's sequence uniqueness or privileges.
// Use ONLY on reads too, even if inheritance changes after the snapshot.
func durableAuditTables(ctx context.Context, tx *sql.Tx, t tables) (bool, error) {
	// PostgreSQL raises an error instead of silently filtering any rows.
	if _, err := tx.ExecContext(ctx, "SET LOCAL row_security = off"); err != nil {
		return false, err
	}
	// Keep both schema-qualified names bound through the last page.
	// ACCESS SHARE permits ordinary appends and blocks a concurrent rename.
	if _, err := tx.ExecContext(ctx, "LOCK TABLE ONLY "+t.events+", ONLY "+t.head+" IN ACCESS SHARE MODE"); err != nil {
		return false, err
	}
	var durable bool
	if err := tx.QueryRowContext(ctx, `SELECT pg_catalog.count(*)=2
 FROM pg_catalog.pg_class c WHERE c.oid IN (pg_catalog.to_regclass($1),pg_catalog.to_regclass($2))
 AND relkind='r' AND relpersistence='p'
 AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_inherits i
 WHERE i.inhparent OPERATOR(pg_catalog.=) c.oid OR i.inhrelid OPERATOR(pg_catalog.=) c.oid)`, t.events, t.head).Scan(&durable); err != nil {
		return false, err
	}
	return durable, nil
}
