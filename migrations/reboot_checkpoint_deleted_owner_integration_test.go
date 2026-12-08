//go:build integration

package migrations

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

// rebootCheckpointDeletedOwnerVersion is this migration's number. If another
// migration takes it first, renumber the file, this constant and the plan
// entry together.
const rebootCheckpointDeletedOwnerVersion = 98

// TestRebootCheckpointDeletedOwnerMigration (CKP-102 CD1/CD2, CKP-118) checks
// the plan identity, then upgrades a version-97 schema: the collection table
// gains the nullable checkpoint_cleanup_operation_id authority column, the
// one-authority CHECK names four columns, the immutability, release and
// collection-authority triggers and both TRUNCATE refusals exist, the
// deleted-owner collection trigger admits suspend_disposed, and no
// machine_checkpoints column changed. Behavior is pinned on PostgreSQL by
// machines.TestCheckpointDeletedAnchorIsImmutable and
// machines.TestRebootRegistration*CheckpointDeletedOwner.
func TestRebootCheckpointDeletedOwnerMigration(t *testing.T) {
	db, ctx := testDatabase(t)
	plan := migrationPlan()
	v := rebootCheckpointDeletedOwnerVersion
	if int64(len(plan)) < int64(v) || plan[v-1].version != int64(v) || plan[v-1].name != "reboot_checkpoint_deleted_owner" || plan[v-1].checksum != fmt.Sprintf("%x", sha256.Sum256([]byte(rebootCheckpointDeletedOwnerSQL))) {
		t.Fatalf("migration %d is %q", v, plan[v-1].name)
	}
	if Version == int64(v) && SHA256 != plan[v-1].checksum {
		t.Fatal("SHA256 constant does not match the latest migration")
	}
	if plan[v-2].checksum != Version97SHA256 || Version97SHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(nodeCACutoverSQL))) {
		t.Fatal("migration 97 identity changed")
	}
	if e := apply(ctx, db, plan[:v-1]); e != nil {
		t.Fatal(e)
	}
	columns := func(table string) string {
		var out string
		if e := db.QueryRowContext(ctx, `SELECT string_agg(column_name||':'||data_type||':'||is_nullable,',' ORDER BY column_name COLLATE "C") FROM information_schema.columns WHERE table_schema=current_schema() AND table_name=$1`, table).Scan(&out); e != nil {
			t.Fatal(e)
		}
		return out
	}
	checkpoints, collections := columns("machine_checkpoints"), columns("machine_reboot_collections")
	if e := apply(ctx, db, plan[:v]); e != nil {
		t.Fatal(e)
	}
	if columns("machine_checkpoints") != checkpoints {
		t.Fatal("machine_checkpoints columns changed")
	}
	if after, want := sortedList(columns("machine_reboot_collections")), sortedList(collections+",checkpoint_cleanup_operation_id:text:YES"); after != want {
		t.Fatalf("collection columns:\n%s\nwant\n%s", after, want)
	}
	var check string
	if e := db.QueryRowContext(ctx, `SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid='machine_reboot_collections'::regclass AND conname='machine_reboot_collections_one_authority'`).Scan(&check); e != nil || !strings.Contains(check, "checkpoint_cleanup_operation_id") || !strings.Contains(check, "deletion_operation_id") {
		t.Fatal("one-authority check", check, e)
	}
	for table, triggers := range map[string][]string{
		"machine_checkpoints":             {"machine_checkpoint_cleanup_history", "machine_checkpoint_cleanup_truncate"},
		"machine_checkpoint_reservations": {"machine_checkpoint_cleanup_release_history", "machine_checkpoint_reservation_cleanup_truncate"},
		"machine_reboot_collections":      {"reboot_checkpoint_deleted_collection_authority", "reboot_deleted_collection_authority"},
	} {
		for _, name := range triggers {
			var enabled string
			if e := db.QueryRowContext(ctx, `SELECT tgenabled FROM pg_trigger WHERE tgrelid=$1::regclass AND tgname=$2 AND NOT tgisinternal`, table, name).Scan(&enabled); e != nil || enabled != "O" {
				t.Fatal("trigger", table, name, enabled, e)
			}
		}
	}
	var body string
	if e := db.QueryRowContext(ctx, `SELECT prosrc FROM pg_proc WHERE proname='require_deleted_reboot_collection'`).Scan(&body); e != nil || !strings.Contains(body, "'suspend_disposed'") || !strings.Contains(body, "'suspend_aborted'") {
		t.Fatal("deleted-owner collection trigger", e)
	}
}

// TestCheckpointCleanupHistoryTriggersUseTheirOwnSchema pins the 0098 row
// triggers' pinned-row lookups to the table's own schema (TG_TABLE_SCHEMA)
// and to the branches that need them. In schema s, a completed checkpoint
// delete on machine m pins P (retired, released hold) and Q (not retired,
// released hold); W is retired and pinned only by another machine's anchor;
// V is retired and pinned only by an anchor without a receipt; U is retired
// and unpinned; R is pinned and its hold is not released. A decoy schema d
// holds machine_checkpoints rows that pin U, V and W and not P. With
// search_path set to d (or to an empty schema), the s-qualified writes are
// still decided by s alone, exactly as the pre-rewrite triggers decided
// them in a single schema.
func TestCheckpointCleanupHistoryTriggersUseTheirOwnSchema(t *testing.T) {
	db, ctx := testDatabase(t)
	if e := apply(ctx, db, migrationPlan()); e != nil {
		t.Fatal(e)
	}
	var s string
	if e := db.QueryRowContext(ctx, `SELECT current_schema()`).Scan(&s); e != nil {
		t.Fatal(e)
	}
	d, empty := s+"_decoy", s+"_empty"
	id := func(c byte) string { return strings.Repeat(string(c), 32) }
	anchor, other, open, P, Q, U, V, W, R := id('a'), id('b'), id('c'), id('1'), id('2'), id('3'), id('4'), id('5'), id('6')
	pins := func(ids ...string) string {
		var out []string
		for _, x := range ids {
			out = append(out, `{"checkpoint_id":"`+x+`"}`)
		}
		return `{"checkpoints":[` + strings.Join(out, ",") + `]}`
	}
	row := func(table, cp, machine, state, cleanup, command, receipt string) string {
		q := `INSERT INTO ` + table + `(id,project_id,machine_id,node_id,issuer_id,source_operation_id,suspend_operation_id,state,discovery,discovery_expires_at,cleanup_operation_id,cleanup_command,cleanup_receipt) VALUES('` + cp + `','p','` + machine + `','n','u','src','sus-` + cp + `','` + state + `','{}',now(),`
		if cleanup == "" {
			return q + `NULL,NULL,NULL)`
		}
		return q + `'` + cleanup + `','` + command + `',` + receipt + `)`
	}
	seed := []string{
		`SET LOCAL session_replication_role=replica`,
		row("machine_checkpoints", anchor, "m", "retired", "del-m", pins(anchor, P, Q, R), `'{}'`),
		row("machine_checkpoints", other, "m2", "retired", "del-m2", pins(other, W), `'{}'`),
		row("machine_checkpoints", open, "m3", "cleaning", "del-m3", pins(open, V), `NULL`),
		row("machine_checkpoints", P, "m", "retired", "", "", ""),
		row("machine_checkpoints", Q, "m", "suspended", "", "", ""),
		row("machine_checkpoints", R, "m", "retired", "", "", ""),
		row("machine_checkpoints", U, "m", "retired", "", "", ""),
		row("machine_checkpoints", V, "m3", "retired", "", "", ""),
		row("machine_checkpoints", W, "m", "retired", "", "", ""),
		`INSERT INTO machine_checkpoint_reservations(checkpoint_id,project_id,node_id,disk_mib,released_at,release_receipt) SELECT x,'p','n',1,now(),'{}' FROM unnest(ARRAY['` + P + `','` + Q + `','` + U + `','` + V + `','` + W + `']) x`,
		`INSERT INTO machine_checkpoint_reservations(checkpoint_id,project_id,node_id,disk_mib) VALUES('` + R + `','p','n',1)`,
		`CREATE SCHEMA ` + d,
		`CREATE SCHEMA ` + empty,
		`CREATE TABLE ` + d + `.machine_checkpoints (LIKE machine_checkpoints INCLUDING DEFAULTS)`,
		row(d+".machine_checkpoints", anchor, "m", "retired", "del-m", pins(anchor, U, V, W), `'{}'`),
		row(d+".machine_checkpoints", U, "m", "retired", "", "", ""),
		row(d+".machine_checkpoints", V, "m3", "retired", "", "", ""),
		row(d+".machine_checkpoints", W, "m", "retired", "", "", ""),
		row(d+".machine_checkpoints", P, "m", "retired", "", "", ""),
	}
	tx, e := db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	for _, q := range seed {
		if _, e = tx.ExecContext(ctx, q); e != nil {
			tx.Rollback()
			t.Fatal(e, q)
		}
	}
	if e = tx.Commit(); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		db.ExecContext(context.Background(), `DROP SCHEMA `+d+` CASCADE; DROP SCHEMA `+empty+` CASCADE`)
	})
	conn, e := db.Conn(ctx)
	if e != nil {
		t.Fatal(e)
	}
	defer conn.Close()
	path := func(p string) {
		t.Helper()
		if _, e := conn.ExecContext(ctx, `SELECT pg_catalog.set_config('search_path',$1,false)`, p); e != nil {
			t.Fatal(e)
		}
	}
	defer path(s)
	cp, hold := s+".machine_checkpoints", s+".machine_checkpoint_reservations"
	for _, c := range []struct {
		path, statement, constraint string
	}{
		// Refused: the pin lives in s only.
		{d, `UPDATE ` + cp + ` SET suspend_receipt='{}' WHERE id='` + P + `'`, "machine_checkpoint_cleanup_history"},
		{d, `UPDATE ` + cp + ` SET machine_id='m9' WHERE id='` + P + `'`, "machine_checkpoint_cleanup_history"},
		{empty, `UPDATE ` + cp + ` SET suspend_receipt='{}' WHERE id='` + P + `'`, "machine_checkpoint_cleanup_history"},
		{d, `UPDATE ` + hold + ` SET release_receipt='{"x":1}' WHERE checkpoint_id='` + P + `'`, "machine_checkpoint_cleanup_release_history"},
		{empty, `DELETE FROM ` + hold + ` WHERE checkpoint_id='` + P + `'`, "machine_checkpoint_cleanup_release_history"},
		{d, `DELETE FROM ` + cp + ` WHERE id='` + P + `'`, "machine_checkpoint_cleanup_history"},
		// Allowed: an unreleased hold (no lookup at all, the d03 case),
		// the hold of a pinned checkpoint that is not retired, a retired
		// row's column the guard does not bind (under s: the 0047 reboot
		// fence trigger on UPDATE resolves machines through search_path),
		// and holds and rows that only d, another machine or an
		// incomplete delete pin.
		{empty, `DELETE FROM ` + hold + ` WHERE checkpoint_id='` + R + `'`, ""},
		{d, `UPDATE ` + hold + ` SET release_receipt='{"x":1}' WHERE checkpoint_id='` + Q + `'`, ""},
		{s, `UPDATE ` + cp + ` SET created_at=created_at WHERE id='` + P + `'`, ""},
		{d, `DELETE FROM ` + hold + ` WHERE checkpoint_id IN ('` + U + `','` + V + `','` + W + `')`, ""},
		{d, `DELETE FROM ` + cp + ` WHERE id IN ('` + U + `','` + V + `','` + W + `')`, ""},
	} {
		path(c.path)
		_, e := conn.ExecContext(ctx, c.statement)
		var pg *pgconn.PgError
		if (c.constraint == "" && e != nil) || (c.constraint != "" && (e == nil || !errors.As(e, &pg) || pg.ConstraintName != c.constraint)) {
			t.Fatalf("search_path %s: %s: %v (want %q)", c.path, c.statement, e, c.constraint)
		}
	}
}
