//go:build integration

package migrations

import (
	"database/sql"
	"errors"
	"fmt"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

// TestQualificationAnchorGuardBypassAttempts tries to get round each 0071
// guard (docs/qualification-anchor-retention.md §2.5, "Guard scope"). The
// guards hold against any ordering of DML in a transaction, deferred
// constraints set IMMEDIATE, upserts and MERGE, and TRUNCATE through every
// CASCADE path, the ledger's own trigger included. They do not hold against
// a superuser's session_replication_role=replica, against the tables' owner
// (ALTER TABLE ... DISABLE TRIGGER; the control plane's role owns them because
// it applies the migrations): those subtests pin the documented boundary.
// Since 0072 an UPDATE that un-accepts an anchor is refused too.
func TestQualificationAnchorGuardBypassAttempts(t *testing.T) {
	db, ctx := testDatabase(t)
	if e := Apply(ctx, db); e != nil {
		t.Fatal(e)
	}
	seedAnchorHistory(t, ctx, db, 100)
	if _, e := db.ExecContext(ctx, `INSERT INTO nodes(id,pool,cert_serial,cert_fingerprint,cert_not_before,cert_not_after,last_sequence,capabilities) VALUES('other','lab','2',decode(repeat('cd',32),'hex'),clock_timestamp(),clock_timestamp()+interval '1 hour',7,'{"os":"linux"}')`); e != nil {
		t.Fatal(e)
	}
	id := func(i int) string { return fmt.Sprintf("%x", md5sum(fmt.Sprintf("id%d", i))) }
	var superuser bool
	if e := db.QueryRowContext(ctx, `SELECT rolsuper FROM pg_roles WHERE rolname=current_user`).Scan(&superuser); e != nil {
		t.Fatal(e)
	}
	// run executes statements in one transaction and commits, returning the
	// first error. Nothing is kept on failure.
	run := func(stmts ...string) error {
		tx, e := db.BeginTx(ctx, nil)
		if e != nil {
			t.Fatal(e)
		}
		defer tx.Rollback()
		for _, s := range stmts {
			if _, e = tx.ExecContext(ctx, s); e != nil {
				return e
			}
		}
		return tx.Commit()
	}
	ledger := func(i int) string {
		return fmt.Sprintf(`INSERT INTO node_qualification_anchors(node_id,generation_sha256,host_generation,challenge_id,receipt_sha256,accepted_at) SELECT node_id,generation_sha256,receipt->'host_generation',id,receipt_sha256,accepted_at FROM node_qualifications WHERE id='%s'`, id(i))
	}
	tombstone := func(i int) string {
		return fmt.Sprintf(`WITH d AS (DELETE FROM node_qualifications WHERE id='%s' RETURNING *) INSERT INTO node_qualification_tombstones(id,node_id,request_key,epoch,generation_sha256,receipt_sha256,issued_at,expires_at,accepted_at,valid_until,retired_at,retirement_key) SELECT id,node_id,request_key,epoch,generation_sha256,receipt_sha256,issued_at,expires_at,accepted_at,valid_until,retired_at,retirement_key FROM d`, id(i))
	}
	// The values of id(1), captured while it is live.
	var gen, hg, receipt, accepted string
	if e := db.QueryRowContext(ctx, `SELECT generation_sha256,receipt->>'host_generation',receipt_sha256,accepted_at::text FROM node_qualifications WHERE id=$1`, id(1)).Scan(&gen, &hg, &receipt, &accepted); e != nil {
		t.Fatal(e)
	}
	want := func(t *testing.T, e error, constraints ...string) {
		t.Helper()
		for _, c := range constraints {
			if constraintNamed(e, c) {
				return
			}
		}
		t.Fatalf("want %v, got %v", constraints, e)
	}
	t.Run("delete_then_ledger", func(t *testing.T) {
		// The ledger row must be written while its source is live, so the
		// prune's order (ledger, then delete) is the only one that works.
		e := run(tombstone(1), fmt.Sprintf(`INSERT INTO node_qualification_anchors(node_id,generation_sha256,host_generation,challenge_id,receipt_sha256,accepted_at) VALUES('existing','%s','%s'::jsonb,'%s','%s','%s')`, gen, hg, id(1), receipt, accepted))
		want(t, e, "node_qualification_anchor_source")
	})
	t.Run("delete_immediate_before_ledger", func(t *testing.T) {
		e := run(`SET CONSTRAINTS node_qualification_tombstone_required IMMEDIATE`, tombstone(2), ledger(2))
		want(t, e, "node_qualification_tombstone_required")
	})
	t.Run("ledger_immediate_before_delete", func(t *testing.T) {
		e := run(ledger(2), `SET CONSTRAINTS ALL IMMEDIATE`, tombstone(2))
		want(t, e, "node_qualification_anchor_removed", "node_qualification_anchor_tombstone")
	})
	t.Run("ledger_for_another_node", func(t *testing.T) {
		e := run(fmt.Sprintf(`INSERT INTO node_qualification_anchors(node_id,generation_sha256,host_generation,challenge_id,receipt_sha256,accepted_at) SELECT 'other',generation_sha256,receipt->'host_generation',id,receipt_sha256,accepted_at FROM node_qualifications WHERE id='%s'`, id(3)), tombstone(3))
		want(t, e, "node_qualification_anchor_source")
	})
	t.Run("insert_then_delete_in_one_transaction", func(t *testing.T) {
		// A new accepted row, its ledger row and its removal in one
		// transaction: the 24-h rule refuses a row that was never old.
		e := run(`INSERT INTO node_qualifications(id,node_id,request_key,epoch,generation_sha256,receipt_sha256,receipt,accepted_at,valid_until) VALUES(md5('fresh'),'existing',md5('fresh-key'),2,repeat('e',64),repeat('e',64),'{"host_generation":{"boot_id":"fresh"}}',clock_timestamp(),clock_timestamp()+interval '15 minutes')`,
			`INSERT INTO node_qualification_anchors(node_id,generation_sha256,host_generation,challenge_id,receipt_sha256,accepted_at) SELECT node_id,generation_sha256,receipt->'host_generation',id,receipt_sha256,accepted_at FROM node_qualifications WHERE id=md5('fresh')`,
			`WITH d AS (DELETE FROM node_qualifications WHERE id=md5('fresh') RETURNING *) INSERT INTO node_qualification_tombstones(id,node_id,request_key,epoch,generation_sha256,receipt_sha256,issued_at,expires_at,accepted_at,valid_until) SELECT id,node_id,request_key,epoch,generation_sha256,receipt_sha256,issued_at,expires_at,accepted_at,valid_until FROM d`)
		want(t, e, "node_qualification_tombstone_required")
	})
	t.Run("upsert_and_merge_cannot_change_the_ledger", func(t *testing.T) {
		if e := run(ledger(10), tombstone(10)); e != nil {
			t.Fatal("legitimate compaction", e)
		}
		// A new accepted row, built from id(11) with a jsonb-equal copy of
		// id(10)'s pair, so its ledger insert conflicts with id(10)'s row on
		// the primary key (0072 refuses moving id(11) itself to that pair).
		if _, e := db.ExecContext(ctx, `INSERT INTO node_qualifications(id,node_id,request_key,epoch,generation_sha256,issued_at,expires_at,receipt_sha256,receipt,accepted_at,valid_until) SELECT md5('pair10'),q.node_id,md5('pair10-key'),q.epoch,a.generation_sha256,q.issued_at,q.expires_at,q.receipt_sha256,jsonb_set(q.receipt,'{host_generation}',a.host_generation),q.accepted_at,q.valid_until FROM node_qualifications q JOIN node_qualification_anchors a ON a.challenge_id=$1 WHERE q.id=$2`, id(10), id(11)); e != nil {
			t.Fatal(e)
		}
		e := run(`INSERT INTO node_qualification_anchors(node_id,generation_sha256,host_generation,challenge_id,receipt_sha256,accepted_at) SELECT node_id,generation_sha256,receipt->'host_generation',id,receipt_sha256,accepted_at FROM node_qualifications WHERE id=md5('pair10') ON CONFLICT (node_id,generation_sha256,host_generation_digest) DO UPDATE SET challenge_id=EXCLUDED.challenge_id,receipt_sha256=EXCLUDED.receipt_sha256`)
		want(t, e, "node_qualification_anchor_immutable")
		e = run(`MERGE INTO node_qualification_anchors a USING (SELECT 'existing' AS node_id) s ON a.node_id=s.node_id WHEN MATCHED THEN DELETE`)
		want(t, e, "node_qualification_anchor_immutable")
		e = run(`MERGE INTO node_qualification_anchors a USING (SELECT 'existing' AS node_id) s ON a.node_id=s.node_id WHEN MATCHED THEN UPDATE SET compacted_at=clock_timestamp()`)
		want(t, e, "node_qualification_anchor_immutable")
	})
	t.Run("no_cascading_foreign_key_reaches_the_ledger", func(t *testing.T) {
		// No FK references the ledger, and its own FKs (to nodes and to its
		// tombstone) and the tombstones' FK to nodes take no action: a DELETE
		// can never cascade into either table.
		var referencing, acting int
		if e := db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM pg_constraint WHERE contype='f' AND confrelid='node_qualification_anchors'::regclass),(SELECT count(*) FROM pg_constraint WHERE contype='f' AND conrelid IN ('node_qualification_anchors'::regclass,'node_qualification_tombstones'::regclass,'node_qualifications'::regclass) AND (confdeltype<>'a' OR confupdtype<>'a'))`).Scan(&referencing, &acting); e != nil || referencing != 0 || acting != 0 {
			t.Fatal("foreign keys", referencing, acting, e)
		}
		e := run(`DELETE FROM nodes WHERE id='existing'`)
		var pg *pgconn.PgError
		if !errors.As(e, &pg) || pg.Code != "23503" {
			t.Fatal("node with ledger rows deleted", e)
		}
	})
	t.Run("ledger_match_is_node_and_generation_scoped", func(t *testing.T) {
		// The delete trigger's ledger clause must match this node's pair:
		// the same host_generation compacted for another node, or under
		// another generation, does not let id(40) or id(41) leave.
		for _, q := range []string{
			fmt.Sprintf(`INSERT INTO node_qualifications(id,node_id,request_key,epoch,generation_sha256,issued_at,expires_at,receipt_sha256,receipt,accepted_at,valid_until) SELECT md5('other40'),'other',md5('other40-key'),epoch,generation_sha256,issued_at,expires_at,receipt_sha256,receipt,accepted_at,valid_until FROM node_qualifications WHERE id='%s'`, id(40)),
			fmt.Sprintf(`INSERT INTO node_qualifications(id,node_id,request_key,epoch,generation_sha256,issued_at,expires_at,receipt_sha256,receipt,accepted_at,valid_until) SELECT md5('regen41'),node_id,md5('regen41-key'),epoch,repeat('9',64),issued_at,expires_at,receipt_sha256,receipt,accepted_at,valid_until FROM node_qualifications WHERE id='%s'`, id(41)),
		} {
			if _, e := db.ExecContext(ctx, q); e != nil {
				t.Fatal(e)
			}
		}
		for _, src := range []string{"other40", "regen41"} {
			if e := run(fmt.Sprintf(`INSERT INTO node_qualification_anchors(node_id,generation_sha256,host_generation,challenge_id,receipt_sha256,accepted_at) SELECT node_id,generation_sha256,receipt->'host_generation',id,receipt_sha256,accepted_at FROM node_qualifications WHERE id=md5('%s')`, src),
				fmt.Sprintf(`WITH d AS (DELETE FROM node_qualifications WHERE id=md5('%s') RETURNING *) INSERT INTO node_qualification_tombstones(id,node_id,request_key,epoch,generation_sha256,receipt_sha256,issued_at,expires_at,accepted_at,valid_until) SELECT id,node_id,request_key,epoch,generation_sha256,receipt_sha256,issued_at,expires_at,accepted_at,valid_until FROM d`, src)); e != nil {
				t.Fatal("compaction of", src, e)
			}
		}
		want(t, run(tombstone(40)), "node_qualification_tombstone_required")
		want(t, run(tombstone(41)), "node_qualification_tombstone_required")
	})
	t.Run("unaccept_then_remove", func(t *testing.T) {
		// Open until 0072 (OPS-35): an UPDATE that un-accepted an anchor let
		// it leave as an expired unaccepted row, with no ledger row. The
		// update guard refuses the UPDATE; every other forbidden UPDATE is in
		// qualification_update_guard_integration_test.go.
		e := run(fmt.Sprintf(`UPDATE node_qualifications SET receipt=NULL,receipt_sha256=NULL,accepted_at=NULL,valid_until=NULL WHERE id='%s'`, id(20)), tombstone(20))
		want(t, e, "node_qualification_update_guard")
	})
	if !superuser {
		t.Log("test role is not a superuser: session_replication_role and owner checks skipped")
		return
	}
	// asRole runs stmts inside one rolled-back transaction as a new
	// non-superuser role with DML rights (and, if owner, owning every table of
	// the test schema). Nothing outlives the transaction, the role included.
	asRole := func(owner bool, stmts ...string) error {
		tx, e := db.BeginTx(ctx, nil)
		if e != nil {
			t.Fatal(e)
		}
		defer tx.Rollback()
		setup := []string{`CREATE ROLE rv_qualification_guard NOSUPERUSER NOLOGIN`, `GRANT USAGE ON SCHEMA ` + currentSchema(t, tx) + ` TO rv_qualification_guard`, `GRANT SELECT,INSERT,UPDATE,DELETE,TRUNCATE ON ALL TABLES IN SCHEMA ` + currentSchema(t, tx) + ` TO rv_qualification_guard`}
		if owner {
			setup = append(setup, `GRANT CREATE ON SCHEMA `+currentSchema(t, tx)+` TO rv_qualification_guard`, `ALTER TABLE node_qualifications OWNER TO rv_qualification_guard`, `ALTER TABLE node_qualification_anchors OWNER TO rv_qualification_guard`, `ALTER TABLE node_qualification_tombstones OWNER TO rv_qualification_guard`)
		}
		for _, s := range append(append(setup, `SET LOCAL ROLE rv_qualification_guard`), stmts...) {
			if _, e = tx.ExecContext(ctx, s); e != nil {
				return e
			}
		}
		_, e = tx.ExecContext(ctx, `SET CONSTRAINTS ALL IMMEDIATE`)
		return e
	}
	denied := func(t *testing.T, e error) {
		t.Helper()
		var pg *pgconn.PgError
		if !errors.As(e, &pg) || pg.Code != "42501" {
			t.Fatalf("want permission denied, got %v", e)
		}
	}
	t.Run("replica_role_needs_superuser", func(t *testing.T) {
		denied(t, asRole(false, `SET LOCAL session_replication_role=replica`))
		// Documented boundary: a superuser skips every trigger and FK.
		tx, e := db.BeginTx(ctx, nil)
		if e != nil {
			t.Fatal(e)
		}
		defer tx.Rollback()
		for _, s := range []string{`SET LOCAL session_replication_role=replica`, fmt.Sprintf(`DELETE FROM node_qualifications WHERE id='%s'`, id(30)), `SET CONSTRAINTS ALL IMMEDIATE`} {
			if _, e = tx.ExecContext(ctx, s); e != nil {
				t.Fatal("documented superuser boundary changed", e)
			}
		}
	})
	t.Run("disable_trigger_needs_owner", func(t *testing.T) {
		for _, table := range []string{"node_qualifications DISABLE TRIGGER node_qualification_tombstone_required", "node_qualification_anchors DISABLE TRIGGER node_qualification_anchor_immutable", "node_qualification_anchors DISABLE TRIGGER node_qualification_anchor_source", "node_qualification_tombstones DISABLE TRIGGER node_qualification_tombstone_truncate", "node_qualifications DISABLE TRIGGER node_qualification_update_guard"} {
			denied(t, asRole(false, `ALTER TABLE `+table))
		}
		// The owner may disable the guards (documented boundary), but not the
		// FK triggers: those need a superuser.
		if e := asRole(true, `ALTER TABLE node_qualifications DISABLE TRIGGER node_qualification_tombstone_required`, fmt.Sprintf(`DELETE FROM node_qualifications WHERE id='%s'`, id(31))); e != nil {
			t.Fatal("documented owner boundary changed", e)
		}
		// So may the 0072 update guard; the integration fixtures' clock
		// shift (internal/qualificationtest) relies on this, and nothing else.
		if e := asRole(true, `ALTER TABLE node_qualifications DISABLE TRIGGER node_qualification_update_guard`, fmt.Sprintf(`UPDATE node_qualifications SET receipt=NULL,receipt_sha256=NULL,accepted_at=NULL,valid_until=NULL WHERE id='%s'`, id(32))); e != nil {
			t.Fatal("documented owner boundary changed", e)
		}
		denied(t, asRole(true, `ALTER TABLE node_qualification_anchors DISABLE TRIGGER ALL`))
	})
	t.Run("truncate_cascade_each_guard_alone", func(t *testing.T) {
		// Each table's own BEFORE TRUNCATE trigger refuses a cascade that
		// reaches it, with every other TRUNCATE trigger of the schema (the
		// other guard and later migrations' tables) disabled.
		only := func(trigger string) string {
			return `DO $$DECLARE r record; BEGIN FOR r IN SELECT c.relname,t.tgname FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid WHERE c.relnamespace=current_schema()::regnamespace AND NOT t.tgisinternal AND (t.tgtype & 32)<>0 AND t.tgname<>'` + trigger + `' LOOP EXECUTE format('ALTER TABLE %I DISABLE TRIGGER %I',r.relname,r.tgname); END LOOP; END$$`
		}
		for trigger, constraint := range map[string]string{
			"node_qualification_anchor_truncate":    "node_qualification_anchor_immutable",
			"node_qualification_tombstone_truncate": "node_qualification_tombstone_immutable",
		} {
			for _, q := range []string{`TRUNCATE nodes CASCADE`, `TRUNCATE node_qualifications CASCADE`, `TRUNCATE node_qualification_tombstones CASCADE`} {
				want(t, run(only(trigger), q), constraint)
			}
		}
	})
	var live, ledgerRows int
	if e := db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM node_qualifications),(SELECT count(*) FROM node_qualification_anchors)`).Scan(&live, &ledgerRows); e != nil || live != 101 || ledgerRows != 3 {
		t.Fatal("bypass attempts changed rows", live, ledgerRows, e)
	}
}

func currentSchema(t *testing.T, tx *sql.Tx) string {
	t.Helper()
	var s string
	if e := tx.QueryRow(`SELECT quote_ident(current_schema())`).Scan(&s); e != nil {
		t.Fatal(e)
	}
	return s
}
