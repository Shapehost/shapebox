//go:build integration

package migrations

import (
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

// Use opaque fixture bytes. Signature and release validation belong to the
// issuer. This test exercises the actual migration's commit-time constraints.
func TestNodeUpgradeHistory(t *testing.T) {
	db, ctx := testDatabase(t)
	if err := Apply(ctx, db); err != nil {
		t.Fatal(err)
	}
	write := func(q string) {
		t.Helper()
		r, err := db.ExecContext(ctx, q)
		if err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		if n, err := r.RowsAffected(); err != nil || n != 1 {
			t.Fatalf("%s: rows=%d err=%v", q, n, err)
		}
	}
	reject := func(err error, constraint string) {
		t.Helper()
		var pg *pgconn.PgError
		if !errors.As(err, &pg) || pg.Code != "23514" || (constraint != "" && pg.ConstraintName != constraint) {
			t.Fatalf("expected check violation %q, got %v", constraint, err)
		}
	}
	write(`INSERT INTO auth_users(id,email,password_hash,platform_admin) VALUES(repeat('a',32),'admin@example.test','unused',true)`)
	write(`INSERT INTO nodes(id,pool,cert_serial,cert_fingerprint,cert_not_before,cert_not_after)
 VALUES(repeat('b',32),'lab','serial',sha256('node'),now(),now()+interval '1 hour')`)
	write(`INSERT INTO node_artifact_policies(id,issuer_user_id,request_key,pool,manifest,manifest_sha256)
 VALUES(repeat('c',32),repeat('a',32),repeat('d',32),'lab','{}',repeat('e',64))`)
	write(`INSERT INTO node_upgrade_heads(node_id,install_receipt_sha256,key_id,head_sha256)
 VALUES(repeat('b',32),sha256('install'),sha256('key'),
 sha256(convert_to('linux_node_service_upgrade_issuer/v1','UTF8')||decode('00','hex')||
 convert_to(repeat('b',32)||encode(sha256('install'),'hex'),'UTF8')))`)

	const issue = `INSERT INTO node_service_upgrades(node_id,install_receipt_sha256,sequence,grant_id,admin_id,
 request_key_sha256,request_sha256,parent_sha256,canonical_entry,envelope,envelope_sha256,
 generation_sha256,manifest_sha256,policy_id,issued_at,expires_at)
 SELECT node_id,install_receipt_sha256,sequence+1,lpad((sequence+1)::text,32,'0'),repeat('a',32),
 sha256(convert_to('request'||sequence,'UTF8')),sha256('inputs'),head_sha256,
 convert_to('entry'||sequence,'UTF8'),convert_to('grant'||sequence,'UTF8'),sha256(convert_to('grant'||sequence,'UTF8')),
 sha256('generation'),sha256('manifest'),repeat('c',32),'2026-01-01 00:00Z','2026-01-01 00:30Z'
 FROM node_upgrade_heads`
	const outcome = `INSERT INTO node_upgrade_outcomes(node_id,install_receipt_sha256,sequence)
 SELECT node_id,install_receipt_sha256,sequence+1 FROM node_upgrade_heads`
	const advance = `UPDATE node_upgrade_heads h SET sequence=u.sequence,head_sha256=sha256(u.canonical_entry),
 canonical_bytes=h.canonical_bytes+octet_length(u.canonical_entry),last_issued_at=u.issued_at
 FROM node_service_upgrades u WHERE u.node_id=h.node_id AND u.install_receipt_sha256=h.install_receipt_sha256 AND u.sequence=h.sequence+1`
	appendGrant := func(complete bool, statements ...string) {
		t.Helper()
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		for _, q := range statements {
			r, err := tx.ExecContext(ctx, q)
			if err != nil {
				t.Fatalf("%s: %v", q, err)
			}
			if n, err := r.RowsAffected(); err != nil || n != 1 {
				t.Fatalf("%s: rows=%d err=%v", q, n, err)
			}
		}
		err = tx.Commit()
		if !complete {
			reject(err, "node_upgrade_complete_append")
		} else if err != nil {
			t.Fatal(err)
		}
	}
	appendGrant(false, issue)
	appendGrant(false, issue, outcome)
	appendGrant(false, issue, advance)
	var clean bool
	if err := db.QueryRowContext(ctx, `SELECT sequence=0 AND canonical_bytes=0 AND NOT EXISTS(TABLE node_service_upgrades)
 AND NOT EXISTS(TABLE node_upgrade_outcomes) FROM node_upgrade_heads`).Scan(&clean); err != nil || !clean {
		t.Fatal("partial append survived", err)
	}
	for range 3 {
		appendGrant(true, issue, outcome, advance)
	}
	for _, q := range []string{
		"DELETE FROM node_service_upgrades",
		"DELETE FROM node_upgrade_heads",
		"DELETE FROM node_upgrade_outcomes",
		"UPDATE node_service_upgrades SET envelope=envelope",
		"TRUNCATE node_upgrade_heads,node_service_upgrades,node_upgrade_outcomes",
	} {
		_, err := db.ExecContext(ctx, q)
		reject(err, "node_upgrade_history_retained")
	}
	_, err := db.ExecContext(ctx, "UPDATE node_upgrade_heads SET sequence=2")
	reject(err, "node_upgrade_head_advance")

	const void = `UPDATE node_upgrade_outcomes SET void_reason='uncordoned',voided_at='2026-01-01 00:01Z' WHERE sequence=1`
	const expire = `UPDATE node_upgrade_outcomes SET expired_at='2026-01-01 00:30Z' WHERE sequence=2`
	const report = `UPDATE node_upgrade_outcomes SET reported_at='2026-01-01 00:31Z',receipt='receipt',report_sha256=sha256('receipt'),authorization_state=`
	write(void)
	write(expire)
	for _, q := range []string{
		`UPDATE node_upgrade_outcomes SET voided_at=NULL,void_reason=NULL WHERE sequence=1`,
		`UPDATE node_upgrade_outcomes SET expired_at=NULL WHERE sequence=2`,
		`UPDATE node_upgrade_outcomes SET expired_at='2026-01-01 00:29Z' WHERE sequence=3`,
		`UPDATE node_upgrade_outcomes SET voided_at='2026-01-01 00:30Z',void_reason='late' WHERE sequence=3`,
		report + "'open' WHERE sequence=1",
		report + "'voided' WHERE sequence=2",
		`UPDATE node_upgrade_outcomes SET reported_at='2026-01-01 00:29Z',receipt='receipt',report_sha256=sha256('receipt'),authorization_state='open' WHERE sequence=2`,
		`UPDATE node_upgrade_outcomes SET reported_at='2026-01-01 00:31Z',receipt='receipt',report_sha256=sha256('other'),authorization_state='open' WHERE sequence=3`,
	} {
		_, err := db.ExecContext(ctx, q)
		reject(err, "")
	}
	write(report + "'voided' WHERE sequence=1")
	write(report + "'open' WHERE sequence=2")
	write(report + "'open' WHERE sequence=3")
	_, err = db.ExecContext(ctx, `UPDATE node_upgrade_outcomes SET receipt='other',report_sha256=sha256('other') WHERE sequence=1`)
	reject(err, "node_upgrade_outcome_transition")
	var retained bool
	if err := db.QueryRowContext(ctx, `SELECT count(*)=3 AND bool_and(receipt='receipt'::bytea)
 AND count(*) FILTER (WHERE void_reason='uncordoned' AND authorization_state='voided')=1
 AND count(*) FILTER (WHERE expired_at IS NOT NULL)=1 FROM node_upgrade_outcomes`).Scan(&retained); err != nil || !retained {
		t.Fatal("lost completion or invalidation evidence", err)
	}
}
