//go:build integration

package migrations

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"testing"
)

func TestPreviewCustomerProofsMigration(t *testing.T) {
	db, ctx := testDatabase(t)
	plan := migrationPlan()[:105]
	if plan[103].checksum != Version104SHA256 || plan[104].name != "preview_customer_proofs" {
		t.Fatal("unexpected preview proof migration identity")
	}
	if err := apply(ctx, db, plan[:104]); err != nil {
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
	exec("", `
 INSERT INTO auth_users(id,email,password_hash,platform_admin)
 VALUES('admin','admin@example.test','unused',true),('other','other@example.test','unused',true);
 INSERT INTO projects(id,name) VALUES('p','First');
 INSERT INTO preview_customer_sites(registration,project_id,installation)
 VALUES('first.test','p',decode(repeat('a',64),'hex'));
 INSERT INTO preview_customer_reservations(binding_id,project_id,installation,registration,generation,origin,actor_id)
 SELECT repeat(id,32),project_id,installation,registration,generation,'https://'||id||'.first.test','admin'
 FROM preview_customer_sites CROSS JOIN (VALUES ('a',1),('b',2)) AS r(id,generation)`)
	const reservations = `SELECT jsonb_agg(r ORDER BY binding_id)::text FROM preview_customer_reservations r`
	original := snapshot(reservations)
	stop := errors.New("stop before preview proof commit")
	err := applyWith(ctx, db, plan, func(ctx context.Context, tx *sql.Tx) error {
		var ready bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM schema_migrations WHERE version=105)
 AND NOT EXISTS(SELECT FROM preview_customer_challenges)
 AND NOT EXISTS(SELECT FROM preview_customer_proofs)`).Scan(&ready); err != nil {
			return err
		}
		if !ready {
			return errors.New("unexpected ledger or preview proof backfill")
		}
		return stop
	})
	if !errors.Is(err, stop) {
		t.Fatal(err)
	}
	var absent bool
	if err := db.QueryRowContext(ctx, `SELECT to_regclass('preview_customer_challenges') IS NULL
 AND to_regclass('preview_customer_proofs') IS NULL`).Scan(&absent); err != nil || !absent || ledgerCount(t, ctx, db) != 104 || snapshot(reservations) != original {
		t.Fatal("rollback changed schema or reservations", err)
	}
	if err := apply(ctx, db, plan); err != nil {
		t.Fatal(err)
	}

	const challenge = `INSERT INTO preview_customer_challenges(binding_id,actor_id,issued_at,expires_at,challenge_hash)
 VALUES(repeat($1,32),$2,$3,$4,$5)`
	const proof = `INSERT INTO preview_customer_proofs(binding_id,actor_id,observed_at,verified_at,receipt_digest,issued_at,expires_at)
 VALUES(repeat($1,32),$2,$3,$4,$5,1700000000,1700000060)`
	const issued, expires, observed, verified = 1700000000, 1700000060, 1700000030, 1700000040
	hash, otherHash := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	digest, otherDigest := bytes.Repeat([]byte{3}, 32), bytes.Repeat([]byte{4}, 32)

	// A reservation alone cannot receive a proof.
	exec("23503", proof, "a", "admin", observed, verified, digest)
	exec("23503", challenge, "c", "admin", issued, expires, hash)
	exec("23503", challenge, "a", "missing", issued, expires, hash)
	exec("23514", challenge, "a", "admin", 0, 60, hash)
	exec("23514", challenge, "a", "admin", issued, issued, hash)
	for _, bad := range [][]byte{make([]byte, 32), hash[:31], append(hash, 1)} {
		exec("23514", challenge, "a", "admin", issued, expires, bad)
	}
	exec("", challenge, "a", "admin", issued, expires, hash)
	exec("23505", challenge, "a", "admin", issued, expires, otherHash)
	exec("23505", challenge, "b", "admin", issued, expires, hash)
	exec("", challenge, "b", "admin", issued, expires, otherHash)

	exec("23503", proof, "a", "missing", observed, verified, digest)
	exec("23514", proof, "a", "admin", issued-1, verified, digest)
	exec("23514", proof, "a", "admin", observed, expires, digest)
	exec("23503", `INSERT INTO preview_customer_proofs(binding_id,actor_id,observed_at,verified_at,receipt_digest,issued_at,expires_at)
 VALUES(repeat('a',32),'admin',$1,$2,$3,$4,$5)`, observed, verified, digest, issued, expires+1)
	exec("23514", proof, "a", "admin", 0, 1, digest)
	exec("23514", proof, "a", "admin", verified, observed, digest)
	for _, bad := range [][]byte{make([]byte, 32), digest[:31], append(digest, 1)} {
		exec("23514", proof, "a", "admin", observed, verified, bad)
	}
	exec("", proof, "a", "admin", observed, verified, digest)
	exec("23505", proof, "a", "admin", observed, verified, otherDigest)
	exec("23505", proof, "b", "admin", observed, verified, digest)
	exec("", proof, "b", "admin", observed, observed, otherDigest)

	const history = `SELECT jsonb_build_array(
 (SELECT jsonb_agg(c ORDER BY binding_id) FROM preview_customer_challenges c),
 (SELECT jsonb_agg(p ORDER BY binding_id) FROM preview_customer_proofs p))::text`
	before := snapshot(history)
	for _, table := range []string{"preview_customer_challenges", "preview_customer_proofs"} {
		exec("23514", "UPDATE "+table+" SET actor_id='other'")
		exec("23514", "DELETE FROM "+table)
		exec("23514", "TRUNCATE "+table+" CASCADE")
	}
	if err := apply(ctx, db, plan[:104]); !errors.Is(err, ErrUnknownVersion) {
		t.Fatal("prior migration plan accepted version 105", err)
	}
	if err := apply(ctx, db, plan); err != nil {
		t.Fatal(err)
	}
	if ledgerCount(t, ctx, db) != 105 || snapshot(reservations) != original || snapshot(history) != before {
		t.Fatal("replay changed reservations or proof history")
	}
}
