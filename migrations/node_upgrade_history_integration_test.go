//go:build integration

package migrations

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

func writeUpgradeRow(t *testing.T, ctx context.Context, db *sql.DB, q string) {
	t.Helper()
	r, err := db.ExecContext(ctx, q)
	if err != nil {
		t.Fatalf("%s: %v", q, err)
	}
	if n, err := r.RowsAffected(); err != nil || n != 1 {
		t.Fatalf("%s: rows=%d err=%v", q, n, err)
	}
}

// Use opaque fixture bytes. Signature and release validation belong to the
// issuer. This test exercises the actual migration's commit-time constraints.
func seedNodeUpgradeGrants(t *testing.T, ctx context.Context, db *sql.DB, count int) {
	t.Helper()
	writeUpgradeRow(t, ctx, db, `INSERT INTO auth_users(id,email,password_hash,platform_admin) VALUES(repeat('a',32),'admin@example.test','unused',true)`)
	writeUpgradeRow(t, ctx, db, `INSERT INTO nodes(id,pool,cert_serial,cert_fingerprint,cert_not_before,cert_not_after)
 VALUES(repeat('b',32),'lab','serial',sha256('node'),now(),now()+interval '1 hour')`)
	writeUpgradeRow(t, ctx, db, `INSERT INTO node_artifact_policies(id,issuer_user_id,request_key,pool,manifest,manifest_sha256)
 VALUES(repeat('c',32),repeat('a',32),repeat('d',32),'lab','{}',repeat('e',64))`)
	writeUpgradeRow(t, ctx, db, `INSERT INTO node_upgrade_heads(node_id,install_receipt_sha256,key_id,head_sha256)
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
			rejectUpgradeChange(t, err, "node_upgrade_complete_append")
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
	for range count {
		appendGrant(true, issue, outcome, advance)
	}
}

func rejectUpgradeChange(t *testing.T, err error, constraint string) {
	t.Helper()
	var pg *pgconn.PgError
	if !errors.As(err, &pg) || pg.Code != "23514" || (constraint != "" && pg.ConstraintName != constraint) {
		t.Fatalf("expected check violation %q, got %v", constraint, err)
	}
}

func TestNodeUpgradeHistory(t *testing.T) {
	db, ctx := testDatabase(t)
	if err := Apply(ctx, db); err != nil {
		t.Fatal(err)
	}
	seedNodeUpgradeGrants(t, ctx, db, 3)
	for _, q := range []string{
		"DELETE FROM node_service_upgrades",
		"DELETE FROM node_upgrade_heads",
		"DELETE FROM node_upgrade_outcomes",
		"UPDATE node_service_upgrades SET envelope=envelope",
		"TRUNCATE node_upgrade_heads,node_service_upgrades,node_upgrade_outcomes",
	} {
		_, err := db.ExecContext(ctx, q)
		rejectUpgradeChange(t, err, "node_upgrade_history_retained")
	}
	_, err := db.ExecContext(ctx, "UPDATE node_upgrade_heads SET sequence=2")
	rejectUpgradeChange(t, err, "node_upgrade_head_advance")

	const void = `UPDATE node_upgrade_outcomes SET void_reason='uncordoned',voided_at='2026-01-01 00:01Z' WHERE sequence=1`
	const expire = `UPDATE node_upgrade_outcomes SET expired_at='2026-01-01 00:30Z' WHERE sequence=2`
	const report = `UPDATE node_upgrade_outcomes SET reported_at='2026-01-01 00:31Z',receipt='receipt',report_sha256=sha256('receipt'),authorization_state=`
	writeUpgradeRow(t, ctx, db, void)
	writeUpgradeRow(t, ctx, db, expire)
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
		rejectUpgradeChange(t, err, "")
	}
	writeUpgradeRow(t, ctx, db, report+"'voided' WHERE sequence=1")
	writeUpgradeRow(t, ctx, db, report+"'open' WHERE sequence=2")
	writeUpgradeRow(t, ctx, db, report+"'open' WHERE sequence=3")
	_, err = db.ExecContext(ctx, `UPDATE node_upgrade_outcomes SET receipt='other',report_sha256=sha256('other') WHERE sequence=1`)
	rejectUpgradeChange(t, err, "node_upgrade_outcome_transition")
	var retained bool
	if err := db.QueryRowContext(ctx, `SELECT count(*)=3 AND bool_and(receipt='receipt'::bytea)
 AND count(*) FILTER (WHERE void_reason='uncordoned' AND authorization_state='voided')=1
 AND count(*) FILTER (WHERE expired_at IS NOT NULL)=1 FROM node_upgrade_outcomes`).Scan(&retained); err != nil || !retained {
		t.Fatal("lost completion or invalidation evidence", err)
	}
}

func TestPopulatedUpgrade99Through100(t *testing.T) {
	db, ctx := testDatabase(t)
	plan := migrationPlan()[:100]
	if err := apply(ctx, db, plan[:99]); err != nil {
		t.Fatal(err)
	}
	seedNodeUpgradeGrants(t, ctx, db, 4)
	// Keep one grant in each state so the index must exclude all three
	// kinds of settled outcomes without losing their evidence.
	writeUpgradeRow(t, ctx, db, `UPDATE node_upgrade_outcomes SET void_reason='uncordoned',voided_at='2026-01-01 00:01Z' WHERE sequence=1`)
	writeUpgradeRow(t, ctx, db, `UPDATE node_upgrade_outcomes SET expired_at='2026-01-01 00:30Z' WHERE sequence=2`)
	writeUpgradeRow(t, ctx, db, `UPDATE node_upgrade_outcomes SET reported_at='2026-01-01 00:31Z',receipt='receipt',
 report_sha256=sha256('receipt'),authorization_state='open' WHERE sequence=3`)
	history := func() string {
		t.Helper()
		var rows string
		if err := db.QueryRowContext(ctx, `SELECT jsonb_build_array(
 (SELECT to_jsonb(h) FROM node_upgrade_heads h),
 (SELECT jsonb_agg(u ORDER BY sequence) FROM node_service_upgrades u),
 (SELECT jsonb_agg(o ORDER BY sequence) FROM node_upgrade_outcomes o),
 (SELECT jsonb_agg(m ORDER BY version) FROM schema_migrations m WHERE version<=99))::text`).Scan(&rows); err != nil {
			t.Fatal(err)
		}
		return rows
	}
	before := history()
	const indexOID = "SELECT coalesce(to_regclass('node_upgrade_unresolved')::bigint,0)"
	check := func(version int, wantOID int64) {
		t.Helper()
		var oid int64
		if err := db.QueryRowContext(ctx, indexOID).Scan(&oid); err != nil {
			t.Fatal(err)
		}
		if oid != wantOID || ledgerCount(t, ctx, db) != version || history() != before {
			t.Fatalf("changed index, ledger or upgrade history at version %d", version)
		}
	}
	interrupted := errors.New("stop before index commit")
	err := applyWith(ctx, db, plan, func(ctx context.Context, tx *sql.Tx) error {
		var ready bool
		if err := tx.QueryRowContext(ctx, `SELECT to_regclass('node_upgrade_unresolved') IS NOT NULL
 AND EXISTS(SELECT FROM schema_migrations WHERE version=100)`).Scan(&ready); err != nil {
			return err
		}
		if !ready {
			return errors.New("index and ledger entry missing before interruption")
		}
		return interrupted
	})
	if !errors.Is(err, interrupted) {
		t.Fatal("unexpected migration outcome", err)
	}
	check(99, 0)
	if err := apply(ctx, db, plan); err != nil {
		t.Fatal(err)
	}
	var oid int64
	if err := db.QueryRowContext(ctx, indexOID).Scan(&oid); err != nil || oid == 0 {
		t.Fatal("missing unresolved index", err)
	}
	check(100, oid)
	if err := apply(ctx, db, plan[:99]); !errors.Is(err, ErrUnknownVersion) {
		t.Fatal("expected older migration plan to refuse version 100", err)
	}
	check(100, oid)
	if err := apply(ctx, db, plan); err != nil {
		t.Fatal(err)
	}
	check(100, oid)
}
