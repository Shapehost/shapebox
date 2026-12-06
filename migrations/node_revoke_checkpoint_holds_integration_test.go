//go:build integration

package migrations

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

// nodeRevokeCheckpointHoldsVersion is this migration's number. If another
// migration takes it first, renumber the file, this constant and the plan
// entry together.
const nodeRevokeCheckpointHoldsVersion = 90

// TestNodeRevokeCheckpointHoldsMigration pins 0090's identity, upgrades a
// version-89 schema and checks the record's guards: a row only for a revoked
// node, at least one hold, and no UPDATE, DELETE or TRUNCATE. The revoke gate
// that writes it is exercised in internal/machines
// (checkpoint_revoke_gate_integration_test.go).
func TestNodeRevokeCheckpointHoldsMigration(t *testing.T) {
	db, ctx := testDatabase(t)
	plan := migrationPlan()
	v := nodeRevokeCheckpointHoldsVersion
	if int64(len(plan)) < int64(v) || plan[v-1].version != int64(v) || plan[v-1].name != "node_revoke_checkpoint_holds" || plan[v-1].checksum != fmt.Sprintf("%x", sha256.Sum256([]byte(nodeRevokeCheckpointHoldsSQL))) || Version90SHA256 != plan[v-1].checksum {
		t.Fatalf("migration %d is %q", v, plan[v-1].name)
	}
	if plan[v-2].checksum != Version89SHA256 || Version89SHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(publicationRestoreFailureSQL))) {
		t.Fatal("migration 89 identity changed")
	}
	if e := apply(ctx, db, plan[:v-1]); e != nil {
		t.Fatal(e)
	}
	if _, e := db.ExecContext(ctx, `INSERT INTO nodes(id,pool,cert_serial,cert_fingerprint,cert_not_before,cert_not_after) VALUES('live','pool','s1',decode(repeat('ab',32),'hex'),clock_timestamp(),clock_timestamp()+interval '1 hour'),('gone','pool','s2',decode(repeat('cd',32),'hex'),clock_timestamp(),clock_timestamp()+interval '1 hour')`); e != nil {
		t.Fatal(e)
	}
	if e := apply(ctx, db, plan[:v]); e != nil {
		t.Fatal(e)
	}
	var rows int
	if e := db.QueryRowContext(ctx, `SELECT count(*) FROM node_revoke_checkpoint_holds`).Scan(&rows); e != nil || rows != 0 {
		t.Fatal("migration wrote rows", rows, e)
	}
	refused := func(constraint, statement string) {
		t.Helper()
		_, e := db.ExecContext(ctx, statement)
		var pg *pgconn.PgError
		if !errors.As(e, &pg) || pg.Code != "23514" || pg.ConstraintName != constraint {
			t.Fatalf("%s: got %v, want 23514 %s", statement, e, constraint)
		}
	}
	insert := func(node string, holds int) string {
		return fmt.Sprintf(`INSERT INTO node_revoke_checkpoint_holds(node_id,basis,actor_id,checkpoint_holds,checkpoint_disk_mib,cold_source_holds,cold_source_disk_mib,resume_copy_holds,resume_copy_disk_mib) VALUES('%s','accepted','admin',%d,64,0,0,0,0)`, node, holds)
	}
	refused("node_revoke_checkpoint_holds_revoked", insert("live", 1))
	if _, e := db.ExecContext(ctx, `UPDATE nodes SET state='Revoked',revoked_at=clock_timestamp() WHERE id='gone'`); e != nil {
		t.Fatal(e)
	}
	refused("node_revoke_checkpoint_holds_present", insert("gone", 0))
	if _, e := db.ExecContext(ctx, insert("gone", 1)); e != nil {
		t.Fatal(e)
	}
	refused("node_revoke_checkpoint_holds_immutable", `UPDATE node_revoke_checkpoint_holds SET checkpoint_holds=2`)
	refused("node_revoke_checkpoint_holds_immutable", `DELETE FROM node_revoke_checkpoint_holds`)
	_, e := db.ExecContext(ctx, `TRUNCATE node_revoke_checkpoint_holds`)
	var pg *pgconn.PgError
	if !errors.As(e, &pg) || pg.Code != "23514" {
		t.Fatal("truncate", e)
	}
	if e := db.QueryRowContext(ctx, `SELECT count(*) FROM node_revoke_checkpoint_holds WHERE node_id='gone' AND basis='accepted' AND actor_id='admin' AND checkpoint_holds=1 AND recorded_at IS NOT NULL`).Scan(&rows); e != nil || rows != 1 {
		t.Fatal("record", rows, e)
	}
}
