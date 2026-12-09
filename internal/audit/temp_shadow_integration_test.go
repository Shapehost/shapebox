//go:build integration

package audit

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/shapehost/shapebox/internal/rolesplittest"
	"github.com/shapehost/shapebox/migrations"
)

// shadow creates, in the only session of db, temporary tables audit_events
// and audit_chain_head (a genesis head). PostgreSQL searches the session's
// pg_temp schema first for every unqualified table name, so an unqualified
// writer or verifier on this session would use these tables.
func shadow(t *testing.T, ctx context.Context, db *sql.DB, schema string) {
	t.Helper()
	for _, q := range []string{
		`CREATE TEMP TABLE audit_events (LIKE ` + schema + `.audit_events)`,
		`CREATE TEMP TABLE audit_chain_head (LIKE ` + schema + `.audit_chain_head INCLUDING DEFAULTS)`,
		`INSERT INTO pg_temp.audit_chain_head(seq,row_hash) VALUES(0,'\x'::bytea)`,
	} {
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatal(q, err)
		}
	}
	// Control: the shadow is in effect for unqualified names.
	for _, name := range []string{"audit_events", "audit_chain_head"} {
		var temp bool
		if err := db.QueryRowContext(ctx, `SELECT relpersistence='t' FROM pg_class WHERE oid=to_regclass($1::text)`, name).Scan(&temp); err != nil || !temp {
			t.Fatalf("unqualified %s is not the temporary table (%v)", name, err)
		}
	}
}

// assertCaptured checks that the real tables hold want events and a head
// at want, and that the session's temporary tables took none.
func assertCaptured(t *testing.T, ctx context.Context, db, admin *sql.DB, schema string, want int64) {
	t.Helper()
	var seq, rows, tempRows, tempSeq int64
	if err := admin.QueryRowContext(ctx, `SELECT (SELECT seq FROM `+schema+`.audit_chain_head),(SELECT count(*) FROM `+schema+`.audit_events)`).Scan(&seq, &rows); err != nil || seq != want || rows != want {
		t.Fatalf("real chain: head %d rows %d, want %d (%v)", seq, rows, want, err)
	}
	if err := db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM pg_temp.audit_events),(SELECT seq FROM pg_temp.audit_chain_head)`).Scan(&tempRows, &tempSeq); err != nil || tempRows != 0 || tempSeq != 0 {
		t.Fatalf("temporary tables captured writes: rows %d head %d (%v)", tempRows, tempSeq, err)
	}
}

// TestRecordIgnoresTemporaryAuditTables (SEC-91): even where the runtime
// role holds TEMPORARY again (which the start check refuses), temporary
// audit_events and audit_chain_head left in a pooled session, as SQL
// injection could leave them, take none of the writer's later events: the
// writer names the tables qualified by the schema seen at start
// (Recorder.Schema, as the control plane configures it) or, with no
// configured schema, by the transaction's own permanent current schema. An
// injected search_path that puts pg_temp first is refused without a
// configured schema and does not matter with one. The verifier on that
// session reads the real tables, or refuses.
func TestRecordIgnoresTemporaryAuditTables(t *testing.T) {
	f := rolesplittest.New(t)
	ctx := context.Background()
	if _, err := migrations.ApplyForRuntime(ctx, f.Owner, f.RuntimeRole, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Owner.ExecContext(ctx, `CREATE TABLE audited_action(id int PRIMARY KEY, n int NOT NULL DEFAULT 0)`); err != nil {
		t.Fatal(err)
	}
	if _, err := migrations.ApplyForRuntime(ctx, f.Owner, f.RuntimeRole, 0); err != nil {
		t.Fatal(err)
	}
	// One pooled session, as in a control plane whose connection an
	// injected statement used before.
	db := f.Runtime
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	schema, err := SessionSchema(ctx, db)
	if err != nil || schema != f.Schema {
		t.Fatalf("session schema %q, want %q (%v)", schema, f.Schema, err)
	}
	if _, err = f.Owner.ExecContext(ctx, "GRANT TEMPORARY ON DATABASE "+f.Database+" TO "+f.RuntimeRole); err != nil {
		t.Fatal(err)
	}
	var refusal *migrations.RuntimeRoleError
	if err = migrations.CheckRuntimeRole(ctx, db, f.RuntimeRole); !errors.As(err, &refusal) || !strings.Contains(refusal.Reason, "may create temporary tables") {
		t.Fatal("start check accepted a runtime role with TEMPORARY", err)
	}
	shadow(t, ctx, db, f.Schema)
	// A temporary table also makes a type of its name, and pg_temp is
	// searched for types before pg_catalog: the writer's jsonb cast and the
	// verifier's text cast name pg_catalog.
	for _, q := range []string{`CREATE TEMP TABLE jsonb(x int)`, `CREATE TEMP TABLE text(x int)`} {
		if _, err = db.ExecContext(ctx, q); err != nil {
			t.Fatal(q, err)
		}
	}
	if _, err = db.ExecContext(ctx, `SELECT '{}'::jsonb`); err == nil {
		t.Fatal("unqualified jsonb is not the temporary type")
	}
	configured := Recorder{Schema: schema}
	if err = record(t, ctx, db, configured, 1, revokeEvent(1)); err != nil {
		t.Fatal("configured writer", err)
	}
	if err = record(t, ctx, db, Recorder{}, 2, revokeEvent(2)); err != nil {
		t.Fatal("writer without a configured schema", err)
	}
	assertCaptured(t, ctx, db, f.Admin, f.Schema, 2)
	if r, e := VerifyDatabase(ctx, db, 1, true); e != nil || r.Result != ResultPassUnanchoredTail || r.Events != 2 || r.LastSeq != 2 {
		t.Fatalf("verify on the shadowed session: %+v %v", r, e)
	}
	// An injected search_path with pg_temp first makes the session's
	// temporary schema its current schema.
	if _, err = db.ExecContext(ctx, `SET search_path = pg_temp, `+f.Schema); err != nil {
		t.Fatal(err)
	}
	if err = record(t, ctx, db, Recorder{}, 3, revokeEvent(3)); !errors.Is(err, ErrSchema) {
		t.Fatal("writer without a configured schema used a temporary schema", err)
	}
	if err = record(t, ctx, db, configured, 4, revokeEvent(4)); err != nil {
		t.Fatal("configured writer under an injected search_path", err)
	}
	assertCaptured(t, ctx, db, f.Admin, f.Schema, 3)
	if _, e := VerifyDatabase(ctx, db, 1, true); !errors.Is(e, ErrSchema) {
		t.Fatal("verifier used a temporary schema", e)
	}
	if _, e := SessionSchema(ctx, db); !errors.Is(e, ErrSchema) {
		t.Fatal("session schema is a temporary schema", e)
	}
	var unqualified int
	if err = db.QueryRowContext(ctx, `SELECT count(*) FROM audit_events`).Scan(&unqualified); err != nil || unqualified != 0 {
		t.Fatal("temporary shadow not in effect", unqualified, err)
	}
}

// TestRuntimeRoleCannotCreateTemporaryAuditTable (SEC-91): after `shapebox db
// migrate` (ApplyForRuntime) the runtime role cannot create a temporary
// table at all, so no temporary audit_events can exist in a control-plane
// session, whatever its search_path.
func TestRuntimeRoleCannotCreateTemporaryAuditTable(t *testing.T) {
	f := rolesplittest.New(t)
	ctx := context.Background()
	if _, err := migrations.ApplyForRuntime(ctx, f.Owner, f.RuntimeRole, 0); err != nil {
		t.Fatal(err)
	}
	if err := migrations.CheckRuntimeRole(ctx, f.Runtime, f.RuntimeRole); err != nil {
		t.Fatal(err)
	}
	conn, err := f.Runtime.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for _, q := range []string{
		`CREATE TEMP TABLE audit_events(seq bigint, row_hash bytea)`,
		`CREATE TEMPORARY TABLE audit_chain_head(seq bigint, row_hash bytea)`,
		`CREATE TEMP TABLE audit_events (LIKE ` + f.Schema + `.audit_events)`,
		`CREATE TEMP VIEW audit_events AS SELECT 1 AS seq`,
		`CREATE TEMP SEQUENCE audit_seq`,
		`CREATE TABLE pg_temp.audit_events(seq bigint)`,
		`SET search_path = pg_temp, ` + f.Schema + `; CREATE TABLE audit_events(seq bigint)`,
	} {
		_, err := conn.ExecContext(ctx, q)
		var pg *pgconn.PgError
		if !errors.As(err, &pg) || pg.Code != "42501" {
			t.Errorf("%s: want insufficient_privilege (42501), got %v", q, err)
		}
	}
	var temp int
	if err = conn.QueryRowContext(ctx, `SELECT count(*) FROM pg_class WHERE relpersistence='t'`).Scan(&temp); err != nil || temp != 0 {
		t.Fatal("a temporary relation exists", temp, err)
	}
}

// TestRecordIgnoresSearchPathFunctions (SEC-91): a runtime role that may
// create in some other schema (here one it was given CREATE on by hand,
// which the start check does not look at) puts its own clock_timestamp,
// current_setting and set_config there, and an injected search_path lists
// that schema before pg_catalog. The configured writer calls only the
// pg_catalog functions: its events are stamped by the real clock, its
// isolation and held-head checks and its lock timeout are the real ones,
// and they land in the real tables.
func TestRecordIgnoresSearchPathFunctions(t *testing.T) {
	f := rolesplittest.New(t)
	ctx := context.Background()
	if _, err := migrations.ApplyForRuntime(ctx, f.Owner, f.RuntimeRole, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Owner.ExecContext(ctx, `CREATE TABLE audited_action(id int PRIMARY KEY, n int NOT NULL DEFAULT 0)`); err != nil {
		t.Fatal(err)
	}
	if _, err := migrations.ApplyForRuntime(ctx, f.Owner, f.RuntimeRole, 0); err != nil {
		t.Fatal(err)
	}
	db := f.Runtime
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	schema, err := SessionSchema(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.Admin.ExecContext(ctx, `CREATE SCHEMA shadow_fn; GRANT USAGE, CREATE ON SCHEMA shadow_fn TO `+f.RuntimeRole); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`CREATE FUNCTION shadow_fn.clock_timestamp() RETURNS timestamptz LANGUAGE sql AS $$SELECT timestamptz '2000-01-01 00:00:00+00'$$`,
		`CREATE FUNCTION shadow_fn.current_setting(text) RETURNS text LANGUAGE sql AS $$SELECT 'serializable'::text$$`,
		`CREATE FUNCTION shadow_fn.current_setting(text, boolean) RETURNS text LANGUAGE sql AS $$SELECT 'held'::text$$`,
		`CREATE FUNCTION shadow_fn.set_config(text, text, boolean) RETURNS text LANGUAGE plpgsql AS $$BEGIN RAISE EXCEPTION 'shadow set_config'; END$$`,
		`SET search_path = shadow_fn, pg_catalog, ` + f.Schema,
	} {
		if _, err = db.ExecContext(ctx, q); err != nil {
			t.Fatal(q, err)
		}
	}
	// Control: the shadow is in effect for unqualified calls.
	var stamp time.Time
	if err = db.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&stamp); err != nil || stamp.Year() != 2000 {
		t.Fatal("unqualified clock_timestamp is not the shadow", stamp, err)
	}
	start := time.Now().Add(-time.Hour)
	for i, r := range []Recorder{{Schema: schema}, {Schema: schema, LockTimeout: time.Second}} {
		if err = record(t, ctx, db, r, i+1, revokeEvent(i+1)); err != nil {
			t.Fatalf("writer %d under shadowing functions: %v", i+1, err)
		}
	}
	var rows, early int64
	if err = f.Admin.QueryRowContext(ctx, `SELECT count(*), count(*) FILTER (WHERE occurred_at < $1) FROM `+f.Schema+`.audit_events`, start).Scan(&rows, &early); err != nil || rows != 2 || early != 0 {
		t.Fatalf("real chain: %d events, %d stamped by the shadow clock (%v)", rows, early, err)
	}
}
