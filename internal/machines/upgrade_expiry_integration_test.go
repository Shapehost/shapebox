//go:build integration

package machines

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
)

// One node has 65 overdue grants across retained installations. Grants 66-69
// are respectively voided, reported, still current and already expired.
// The two groups of equal deadlines test the grant ID tie breaker.
func TestUpgradeExpiryBoundedAtomicReplay(t *testing.T) {
	s, db, ctx, _ := admissionFixture(t)
	node := strings.Repeat("b", 32)
	seedExpiryHistory(t, db, ctx)
	before := auditCount(t, ctx, db)
	check := func(want int) {
		t.Helper()
		var ok bool
		err := db.QueryRowContext(ctx, `WITH expected AS (
 SELECT install_receipt_sha256,encode(envelope_sha256,'hex') digest, expires_at, grant_id FROM node_service_upgrades
 WHERE grant_id::int<=65 ORDER BY expires_at,grant_id LIMIT $1::bigint
 )
 SELECT (SELECT count(*) FROM node_upgrade_outcomes WHERE expired_at IS NOT NULL)=$1+1
 AND NOT EXISTS (SELECT 1 FROM expected e JOIN node_upgrade_outcomes o ON o.install_receipt_sha256=e.install_receipt_sha256 WHERE o.expired_at IS NULL)
 AND ARRAY(SELECT details->>'authorization_sha256' FROM audit_events WHERE action='node.upgrade.expired'
 AND actor_kind='system' AND target_id=$2 ORDER BY seq)=ARRAY(SELECT digest FROM expected ORDER BY expires_at,grant_id)`, want, node).Scan(&ok)
		if err != nil || !ok || auditCount(t, ctx, db) != before+want {
			t.Fatalf("expected %d committed expiries in order: %v %v", want, ok, err)
		}
	}
	hold, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer hold.Rollback()
	var locked string
	if err := hold.QueryRowContext(ctx, "SELECT id FROM nodes WHERE id=$1 FOR UPDATE", node).Scan(&locked); err != nil {
		t.Fatal(err)
	}
	short, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if n, err := s.ExpireUpgrades(short); err != nil || n != 0 {
		t.Fatal("locked node", n, err)
	}
	if err := hold.Rollback(); err != nil {
		t.Fatal(err)
	}
	check(0)
	err = withHeldHead(t, ctx, db, func() error {
		n, e := s.ExpireUpgrades(ctx)
		if n != 0 {
			t.Fatal("uncommitted count", n)
		}
		return e
	})
	if !errors.Is(err, audit.ErrHeadBusy) {
		t.Fatal("audit rollback", err)
	}
	check(0)
	total := 0
	for _, want := range []int{64, 1, 0} {
		if n, err := s.ExpireUpgrades(ctx); err != nil || n != want {
			t.Fatalf("expected %d, got %d: %v", want, n, err)
		}
		total += want
		check(total)
	}
}

func seedExpiryHistory(t *testing.T, db *sql.DB, ctx context.Context) {
	t.Helper()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	for _, q := range []string{
		`INSERT INTO auth_users(id,email,password_hash,platform_admin) VALUES(repeat('a',32),'issuer@example.test','unused',true)`,
		`INSERT INTO nodes(id,pool,cert_serial,cert_fingerprint,cert_not_before,cert_not_after)
 VALUES(repeat('b',32),'lab','expiry',sha256('node'),now(),now()+interval '1 hour')`,
		`INSERT INTO node_upgrade_heads(node_id,install_receipt_sha256,key_id,head_sha256)
 SELECT repeat('b',32),d,sha256('key'),sha256(convert_to('linux_node_service_upgrade_issuer/v1','UTF8')||
 decode('00','hex')||convert_to(repeat('b',32)||encode(d,'hex'),'UTF8'))
 FROM (SELECT sha256(convert_to(i::text,'UTF8')) d FROM generate_series(1,69) i) x`,
		`INSERT INTO node_service_upgrades(node_id,install_receipt_sha256,sequence,grant_id,admin_id,
 request_key_sha256,request_sha256,parent_sha256,canonical_entry,envelope,envelope_sha256,
 generation_sha256,manifest_sha256,policy_id,issued_at,expires_at)
 SELECT node_id,install_receipt_sha256,1,lpad(i::text,32,'0'),repeat('a',32),install_receipt_sha256,
 sha256('inputs'),head_sha256,'entry',convert_to('grant:'||i::text,'UTF8'),sha256(convert_to('grant:'||i::text,'UTF8')),
 sha256('generation'),sha256('manifest'),repeat('c',32),now()-interval '10 minutes',
 now()+CASE WHEN i=68 THEN interval '10 minutes' WHEN i%2=0 THEN interval '-3 minutes' ELSE interval '-2 minutes' END
 FROM node_upgrade_heads JOIN generate_series(69,1,-1) i ON install_receipt_sha256=sha256(convert_to(i::text,'UTF8'))`,
		`INSERT INTO node_upgrade_outcomes(node_id,install_receipt_sha256,sequence)
 SELECT node_id,install_receipt_sha256,1 FROM node_upgrade_heads`,
		`UPDATE node_upgrade_heads SET sequence=1,canonical_bytes=5,head_sha256=sha256('entry'),last_issued_at=now()-interval '10 minutes'`,
		`UPDATE node_upgrade_outcomes SET voided_at=now()-interval '5 minutes',void_reason='uncordoned' WHERE install_receipt_sha256=sha256('66')`,
		`UPDATE node_upgrade_outcomes SET reported_at=now()-interval '5 minutes',receipt='receipt',report_sha256=sha256('receipt'),authorization_state='open' WHERE install_receipt_sha256=sha256('67')`,
		`UPDATE node_upgrade_outcomes SET expired_at=now()-interval '1 minute' WHERE install_receipt_sha256=sha256('69')`,
	} {
		if _, err := tx.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

}
