//go:build integration

package migrations

import (
	"crypto/sha256"
	"fmt"
	"testing"
)

// certificateRecoveryCancellationVersion is this migration's number. If
// another migration takes it first, renumber the file, its embed, its plan
// entry, the SHA256 constants and this constant.
const certificateRecoveryCancellationVersion = 73

// TestCertificateRecoveryCancellationUpgrade applies the INS-08 migration to a
// database at the previous version holding a pending and a consumed recovery
// ticket. It changes no row, cancels nothing and writes no audit record; the
// plan entry and checksum match the file; the new constraints then hold on the
// upgraded rows.
func TestCertificateRecoveryCancellationUpgrade(t *testing.T) {
	db, ctx := testDatabase(t)
	plan := migrationPlan()
	v := certificateRecoveryCancellationVersion
	if e := apply(ctx, db, plan[:v-1]); e != nil {
		t.Fatal(e)
	}
	for _, q := range []string{
		`INSERT INTO auth_users(id,email,password_hash,platform_admin) VALUES('admin','admin@example.test','unused',true)`,
		`INSERT INTO nodes(id,pool,cert_serial,cert_fingerprint,cert_not_before,cert_not_after) VALUES('node','lab','old',decode(repeat('ab',32),'hex'),clock_timestamp()-interval '2 hours',clock_timestamp()-interval '1 hour')`,
		`INSERT INTO node_certificate_recoveries(id,node_id,issuer_user_id,request_key,prior_fingerprint,csr_sha256,token_hash,ttl_seconds,expires_at) VALUES(repeat('1',32),'node','admin','pending',decode(repeat('ab',32),'hex'),decode(repeat('01',32),'hex'),decode(repeat('02',32),'hex'),300,clock_timestamp()+interval '5 minutes')`,
		`INSERT INTO node_certificate_recoveries(id,node_id,issuer_user_id,request_key,prior_fingerprint,csr_sha256,token_hash,ttl_seconds,expires_at,consumed_at,certificate_pem,ca_pem,new_fingerprint) VALUES(repeat('2',32),'node','admin','consumed',decode(repeat('ab',32),'hex'),decode(repeat('03',32),'hex'),decode(repeat('04',32),'hex'),300,clock_timestamp()+interval '5 minutes',clock_timestamp(),'cert','ca',decode(repeat('cd',32),'hex'))`,
	} {
		if _, e := db.ExecContext(ctx, q); e != nil {
			t.Fatal(e)
		}
	}
	snapshot := func() string {
		var out string
		if e := db.QueryRowContext(ctx, `SELECT jsonb_agg(to_jsonb(r)-'cancelled_at' ORDER BY r.id)::text FROM node_certificate_recoveries r`).Scan(&out); e != nil {
			t.Fatal(e)
		}
		return out
	}
	before := snapshot()
	for i := 0; i < 2; i++ {
		if e := Apply(ctx, db); e != nil {
			t.Fatal(e)
		}
		if snapshot() != before {
			t.Fatal("upgrade changed recovery tickets")
		}
		if e := Verify(ctx, db); e != nil {
			t.Fatal(e)
		}
	}
	var cancelled, audits int
	var checksum string
	if e := db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM node_certificate_recoveries WHERE cancelled_at IS NOT NULL),(SELECT count(*) FROM node_certificate_recovery_cancellations),(SELECT sha256 FROM schema_migrations WHERE version=$1)`, v).Scan(&cancelled, &audits, &checksum); e != nil {
		t.Fatal(e)
	}
	entry := plan[v-1]
	sum := fmt.Sprintf("%x", sha256.Sum256([]byte(nodeCertificateRecoveryCancellationSQL)))
	if cancelled != 0 || audits != 0 || entry.version != int64(v) || entry.name != "node_certificate_recovery_cancellation" || entry.checksum != sum || checksum != sum {
		t.Fatal("upgraded schema or plan entry", cancelled, audits, entry.version, entry.name)
	}
	if Version == int64(v) && SHA256 != sum {
		t.Fatal("SHA256 constant does not match the latest migration")
	}
	// The upgraded pending ticket cancels once and is then final; the
	// upgraded consumed ticket never cancels.
	if _, e := db.ExecContext(ctx, `UPDATE node_certificate_recoveries SET cancelled_at=clock_timestamp() WHERE id=repeat('1',32)`); e != nil {
		t.Fatal("cancel upgraded pending ticket", e)
	}
	if _, e := db.ExecContext(ctx, `INSERT INTO node_certificate_recovery_cancellations(recovery_id,actor_user_id,reason,ticket_state) VALUES(repeat('1',32),'admin','withdrawn','pending')`); e != nil {
		t.Fatal("audit upgraded pending ticket", e)
	}
	for q, constraint := range map[string]string{
		`UPDATE node_certificate_recoveries SET cancelled_at=NULL WHERE id=repeat('1',32)`:                                                                        "node_certificate_recovery_cancel_final",
		`UPDATE node_certificate_recoveries SET cancelled_at=clock_timestamp() WHERE id=repeat('2',32)`:                                                           "node_certificate_recovery_cancel_unconsumed",
		`INSERT INTO node_certificate_recovery_cancellations(recovery_id,actor_user_id,reason,ticket_state) VALUES(repeat('1',32),'admin','withdrawn','pending')`: "node_certificate_recovery_cancellations_pkey",
		`INSERT INTO node_certificate_recovery_cancellations(recovery_id,actor_user_id,reason,ticket_state) VALUES(repeat('3',32),'admin','withdrawn','pending')`: "node_certificate_recovery_cancellations_recovery_id_fkey",
	} {
		if _, e := db.ExecContext(ctx, q); !constraintNamed(e, constraint) {
			t.Fatalf("%s: want %s, got %v", q, constraint, e)
		}
	}
}
