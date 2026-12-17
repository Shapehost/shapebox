//go:build integration

package migrations

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"testing"
)

func TestPreviewCustomerAssignmentMigration(t *testing.T) {
	db, ctx := testDatabase(t)
	plan := migrationPlan()[:106]
	if plan[104].checksum != Version105SHA256 || plan[105].name != "preview_customer_assignment" {
		t.Fatal("unexpected preview assignment migration identity")
	}
	if err := apply(ctx, db, plan[:105]); err != nil {
		t.Fatal(err)
	}
	exec := func(want, query string, args ...any) {
		t.Helper()
		_, err := db.ExecContext(ctx, query, args...)
		if want == "" && err != nil || sqlState(err) != want {
			t.Fatalf("%s: want SQLSTATE %q, got %v", query, want, err)
		}
	}
	// A previously verified reservation must never acquire a retroactive assignment.
	exec("", `
 INSERT INTO auth_users(id,email,password_hash,platform_admin) VALUES('admin','admin@example.test','unused',true);
 INSERT INTO projects(id,name) VALUES('p','First');
 INSERT INTO preview_customer_sites(registration,project_id,installation)
 VALUES('first.test','p',decode(repeat('a',64),'hex'));
 INSERT INTO preview_customer_reservations(binding_id,project_id,installation,registration,generation,origin,actor_id)
 SELECT repeat('a',32),project_id,installation,registration,1,'https://app.first.test','admin' FROM preview_customer_sites;
 INSERT INTO preview_customer_challenges(binding_id,actor_id,issued_at,expires_at,challenge_hash)
 VALUES(repeat('a',32),'admin',1700000000,1700000060,decode(repeat('b',64),'hex'));
 INSERT INTO preview_customer_proofs(binding_id,actor_id,issued_at,expires_at,observed_at,verified_at,receipt_digest)
 VALUES(repeat('a',32),'admin',1700000000,1700000060,1700000030,1700000040,decode(repeat('c',64),'hex'))`)
	history := func() string {
		t.Helper()
		var result string
		if err := db.QueryRowContext(ctx, `SELECT jsonb_build_array(to_jsonb(r)-'assignment_hash',c,p)::text
 FROM preview_customer_reservations r
 JOIN preview_customer_challenges c USING(binding_id)
 JOIN preview_customer_proofs p USING(binding_id)
 WHERE r.binding_id=repeat('a',32)`).Scan(&result); err != nil {
			t.Fatal(err)
		}
		return result
	}
	original := history()
	stop := errors.New("stop before preview assignment commit")
	err := applyWith(ctx, db, plan, func(ctx context.Context, tx *sql.Tx) error {
		var ready bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM schema_migrations WHERE version=106)
 AND (SELECT count(*)=1 AND count(assignment_hash)=0 FROM preview_customer_reservations)`).Scan(&ready); err != nil {
			return err
		}
		if !ready {
			return errors.New("unexpected ledger or assignment backfill")
		}
		return stop
	})
	if !errors.Is(err, stop) {
		t.Fatal("unexpected interruption result", err)
	}
	var column bool
	if err := db.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM pg_attribute
 WHERE attrelid='preview_customer_reservations'::regclass AND attname='assignment_hash')`).Scan(&column); err != nil || column || ledgerCount(t, ctx, db) != 105 || history() != original {
		t.Fatal("rollback changed schema or legacy history", err)
	}
	if err := apply(ctx, db, plan); err != nil {
		t.Fatal(err)
	}

	const reserve = `INSERT INTO preview_customer_reservations(binding_id,project_id,installation,registration,generation,origin,actor_id,assignment_hash)
 SELECT repeat('b',32),project_id,installation,registration,2,'https://new.first.test','admin',$1 FROM preview_customer_sites`
	digest := make([]byte, 32)
	digest[31] = 1
	for _, bad := range [][]byte{{}, make([]byte, 32), bytes.Repeat([]byte{1}, 31), append(digest, 1)} {
		exec("23514", reserve, bad)
	}
	exec("", reserve, digest)
	check := func() {
		t.Helper()
		var ok bool
		if err := db.QueryRowContext(ctx, `SELECT count(*)=2
 AND count(*) FILTER (WHERE binding_id=repeat('a',32) AND assignment_hash IS NULL)=1
 AND count(*) FILTER (WHERE binding_id=repeat('b',32) AND assignment_hash=$1)=1
 FROM preview_customer_reservations`, digest).Scan(&ok); err != nil || !ok || history() != original || ledgerCount(t, ctx, db) != 106 {
			t.Fatal("unexpected assignment or changed history", err)
		}
	}
	check()
	exec("23514", `UPDATE preview_customer_reservations SET assignment_hash=$1 WHERE generation=1`, digest)
	exec("23514", `UPDATE preview_customer_reservations SET assignment_hash=NULL WHERE generation=2`)
	exec("23514", `DELETE FROM preview_customer_reservations WHERE generation=2`)
	exec("23514", `TRUNCATE preview_customer_reservations CASCADE`)
	if err := apply(ctx, db, plan[:105]); !errors.Is(err, ErrUnknownVersion) {
		t.Fatal("prior migration plan accepted version 106", err)
	}
	if err := apply(ctx, db, plan); err != nil {
		t.Fatal(err)
	}
	check()
}
