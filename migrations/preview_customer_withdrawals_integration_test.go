//go:build integration

package migrations

import (
	"context"
	"database/sql"
	"errors"
	"testing"
)

func TestPreviewCustomerWithdrawalsMigration(t *testing.T) {
	db, ctx := testDatabase(t)
	plan := migrationPlan()[:107]
	if plan[105].checksum != Version106SHA256 || plan[106].name != "preview_customer_withdrawals" {
		t.Fatal("unexpected preview withdrawal migration identity")
	}
	if err := apply(ctx, db, plan[:106]); err != nil {
		t.Fatal(err)
	}
	exec := func(want, query string, args ...any) {
		t.Helper()
		_, err := db.ExecContext(ctx, query, args...)
		if want == "" && err != nil || sqlState(err) != want {
			t.Fatalf("%s: want SQLSTATE %q, got %v", query, want, err)
		}
	}
	snapshot := func(query string) string {
		t.Helper()
		var result string
		if err := db.QueryRowContext(ctx, query).Scan(&result); err != nil {
			t.Fatal(err)
		}
		return result
	}
	// Include a legacy reservation without an assignment, its challenge and
	// proof, and assigned reservations that have never received a challenge.
	exec("", `
 INSERT INTO auth_users(id,email,password_hash,platform_admin) VALUES('admin','admin@example.test','unused',true);
 INSERT INTO projects(id,name) VALUES('p','First');
 INSERT INTO preview_customer_sites(registration,project_id,installation)
 VALUES('first.test','p',decode(repeat('a',64),'hex'));
 INSERT INTO preview_customer_reservations(binding_id,project_id,installation,registration,generation,origin,actor_id,assignment_hash)
 SELECT repeat(id,32),project_id,installation,registration,generation,'https://'||id||'.first.test','admin',
 CASE WHEN generation>1 THEN decode(repeat(id,64),'hex') END
 FROM preview_customer_sites CROSS JOIN (VALUES ('a',1),('b',2),('c',3),('d',4),('e',5)) AS r(id,generation);
 INSERT INTO preview_customer_challenges(binding_id,actor_id,issued_at,expires_at,challenge_hash)
 VALUES(repeat('a',32),'admin',1700000000,1700000060,decode(repeat('b',64),'hex'));
 INSERT INTO preview_customer_proofs(binding_id,actor_id,issued_at,expires_at,observed_at,verified_at,receipt_digest)
 VALUES(repeat('a',32),'admin',1700000000,1700000060,1700000030,1700000040,decode(repeat('c',64),'hex'))`)
	const history = `SELECT jsonb_build_array(
 (SELECT jsonb_agg(s ORDER BY registration) FROM preview_customer_sites s),
 (SELECT jsonb_agg(r ORDER BY binding_id) FROM preview_customer_reservations r),
 (SELECT jsonb_agg(c ORDER BY binding_id) FROM preview_customer_challenges c),
 (SELECT jsonb_agg(p ORDER BY binding_id) FROM preview_customer_proofs p))::text`
	original := snapshot(history)
	stop := errors.New("stop before preview withdrawal commit")
	err := applyWith(ctx, db, plan, func(ctx context.Context, tx *sql.Tx) error {
		var ready bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM schema_migrations WHERE version=107)
 AND NOT EXISTS(SELECT FROM preview_customer_withdrawals)`).Scan(&ready); err != nil {
			return err
		}
		if !ready {
			return errors.New("unexpected ledger or withdrawal backfill")
		}
		return stop
	})
	if !errors.Is(err, stop) {
		t.Fatal("unexpected interruption result", err)
	}
	var absent bool
	if err := db.QueryRowContext(ctx, `SELECT to_regclass('preview_customer_withdrawals') IS NULL`).Scan(&absent); err != nil || !absent || ledgerCount(t, ctx, db) != 106 || snapshot(history) != original {
		t.Fatal("rollback changed schema or preview history", err)
	}
	if err := apply(ctx, db, plan); err != nil {
		t.Fatal(err)
	}
	if snapshot(history) != original || snapshot(`SELECT count(*)::text FROM preview_customer_withdrawals`) != "0" {
		t.Fatal("migration changed existing history or inferred withdrawals")
	}

	const withdraw = `INSERT INTO preview_customer_withdrawals(binding_id,actor_id,reason)
 VALUES(repeat($1,32),$2,$3)`
	exec("23503", withdraw, "f", "admin", "revoked")
	exec("23503", withdraw, "a", "missing", "revoked")
	exec("23502", withdraw, "a", "admin", nil)
	for _, bad := range []string{"", "REVOKED", "revoked ", "unknown"} {
		exec("23514", withdraw, "a", "admin", bad)
	}
	const timed = `INSERT INTO preview_customer_withdrawals(binding_id,actor_id,reason,withdrawn_at)
 VALUES(repeat('a',32),'admin','revoked',$1::text::timestamptz)`
	exec("23502", timed, nil)
	exec("23514", timed, "infinity")
	exec("23514", timed, "-infinity")
	for i, reason := range []string{"revoked", "proof_expired", "delegation_changed", "ownership_lost", "invalid_tls"} {
		exec("", withdraw, string("abcde"[i]), "admin", reason)
	}
	exec("23505", withdraw, "a", "admin", "ownership_lost")
	if snapshot(`SELECT count(*)::text FROM preview_customer_withdrawals WHERE isfinite(withdrawn_at)`) != "5" {
		t.Fatal("expected five withdrawals with finite default timestamps")
	}
	const withdrawals = `SELECT jsonb_agg(w ORDER BY binding_id)::text FROM preview_customer_withdrawals w`
	before := snapshot(withdrawals)
	exec("23514", `UPDATE preview_customer_withdrawals SET reason='ownership_lost' WHERE reason='revoked'`)
	exec("23514", `DELETE FROM preview_customer_withdrawals`)
	exec("23514", `TRUNCATE preview_customer_withdrawals`)
	if err := apply(ctx, db, plan[:106]); !errors.Is(err, ErrUnknownVersion) {
		t.Fatal("prior migration plan accepted version 107", err)
	}
	if err := apply(ctx, db, plan); err != nil {
		t.Fatal(err)
	}
	if ledgerCount(t, ctx, db) != 107 || snapshot(history) != original || snapshot(withdrawals) != before {
		t.Fatal("replay changed preview history or withdrawals")
	}
}
