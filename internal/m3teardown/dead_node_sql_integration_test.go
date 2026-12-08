//go:build integration && linux

package m3teardown

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/shapehost/shapebox/migrations"
)

// TestDeadNodeQueryAgainstMigratedSchema: the dead node evidence decodes
// strictly on the migrated schema and judges every expiry by the database's
// clock: the W2′ node revoked with only expired certificates passes
// checkDeadNodeEvidence; an unrevoked row, a certificate (current or
// rotated) still valid, or an open recovery ticket refuses; a consumed or
// expired ticket does not count.
func TestDeadNodeQueryAgainstMigratedSchema(t *testing.T) {
	dsn := os.Getenv("AGENTS_CLOUD_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set an isolated AGENTS_CLOUD_TEST_DATABASE_URL with CREATEDB and CREATEROLE")
	}
	useInstall(t, InstallM5W5Abandon)
	config, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal("invalid test database configuration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	admin := stdlib.OpenDB(*config)
	defer admin.Close()
	var random [6]byte
	rand.Read(random[:])
	name := "m3dn_" + hex.EncodeToString(random[:])
	if _, err = admin.ExecContext(ctx, "CREATE DATABASE "+name); err != nil {
		t.Skip("test role cannot create a database: ", err)
	}
	defer admin.ExecContext(context.Background(), "DROP DATABASE IF EXISTS "+name+" WITH (FORCE)")
	dbConfig := config.Copy()
	dbConfig.Database = name
	db := stdlib.OpenDB(*dbConfig)
	defer db.Close()
	if err = migrations.Apply(ctx, db); err != nil {
		t.Fatal(err)
	}
	q, err := deadNodeQuery()
	if err != nil {
		t.Fatal(err)
	}
	read := func() DeadNodeEvidence {
		t.Helper()
		var raw []byte
		if err := db.QueryRowContext(ctx, q).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		var ev DeadNodeEvidence
		if err := decodeOne(raw, &ev); err != nil {
			t.Fatalf("%v: %s", err, raw)
		}
		return ev
	}
	exec := func(stmt string, args ...any) {
		t.Helper()
		tx, err := db.BeginTx(ctx, &sql.TxOptions{})
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if _, err = tx.ExecContext(ctx, `SET LOCAL session_replication_role = replica`); err != nil {
			t.Skip("seeding needs a superuser test role: ", err)
		}
		if _, err = tx.ExecContext(ctx, stmt, args...); err != nil {
			t.Fatal(stmt, err)
		}
		if err = tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	// No row: no output, which the host adapter refuses.
	var raw []byte
	if err = db.QueryRowContext(ctx, q).Scan(&raw); err != sql.ErrNoRows {
		t.Fatalf("no node row: %v %s", err, raw)
	}
	node := ReservedNodeID
	oldFP, curFP := strings.Repeat("cd", 32), strings.Repeat("ab", 32)
	// The W2′ node: enrolled at about 09:12Z, rotated once, down since its
	// certificate's last hour; both certificates expired.
	exec(`INSERT INTO nodes(id,pool,cert_serial,cert_fingerprint,cert_not_before,cert_not_after) VALUES($1,'lab','2',decode($2,'hex'),clock_timestamp()-interval '3 hours',clock_timestamp()-interval '2 hours')`, node, curFP)
	exec(`INSERT INTO node_certificates(fingerprint,node_id,serial,certificate_pem,not_before,not_after,status) VALUES(decode($2,'hex'),$1,'1','old',clock_timestamp()-interval '4 hours',clock_timestamp()-interval '3 hours','retired'),(decode($3,'hex'),$1,'2','cur',clock_timestamp()-interval '3 hours',clock_timestamp()-interval '2 hours','active')`, node, oldFP, curFP)
	// Another node's valid certificate is not this node's evidence.
	exec(`INSERT INTO nodes(id,pool,cert_serial,cert_fingerprint,cert_not_before,cert_not_after) VALUES(repeat('e',32),'lab','9',decode(repeat('ee',32),'hex'),clock_timestamp(),clock_timestamp()+interval '1 hour')`)
	exec(`INSERT INTO node_certificates(fingerprint,node_id,serial,certificate_pem,not_before,not_after,status) VALUES(decode(repeat('ee',32),'hex'),repeat('e',32),'9','x',clock_timestamp(),clock_timestamp()+interval '1 hour','active')`)

	ev := read()
	if ev.State != "Validating" || ev.RevokedAt != "" || !ev.CertExpired || ev.Unexpired != 0 || len(ev.Certificates) != 2 {
		t.Fatalf("unrevoked evidence %+v", ev)
	}
	if err = checkDeadNodeEvidence(ev, m5Abandon()); err == nil || !strings.Contains(err.Error(), "revoked_at not set") {
		t.Fatalf("unrevoked node: %v", err)
	}
	// M5-H7: the CP-only revoke (enrollment.Store.Revoke's update).
	exec(`UPDATE nodes SET state='Revoked',revoked_at=COALESCE(revoked_at,clock_timestamp()) WHERE id=$1`, node)
	ev = read()
	if err = checkDeadNodeEvidence(ev, m5Abandon()); err != nil {
		t.Fatalf("%v: %+v", err, ev)
	}
	if ev.ID != node || ev.CertFingerprint != curFP || ev.Certificates[0].Fingerprint != oldFP || ev.Certificates[0].Status != "retired" || ev.Certificates[1].Status != "active" ||
		!strings.HasSuffix(ev.RevokedAt, "Z") || !strings.HasSuffix(ev.CertNotAfter, "Z") || len(ev.ReadAt) != len("2026-11-23T20:15:00.000000Z") {
		t.Fatalf("evidence %+v", ev)
	}
	// Re-read: equal except the read time (apply's comparison).
	again := read()
	again.ReadAt = ev.ReadAt
	if !reflect.DeepEqual(again, ev) {
		t.Fatalf("re-read differs: %+v / %+v", again, ev)
	}

	// A recovery ticket: open counts, consumed or expired does not.
	exec(`INSERT INTO node_certificate_recoveries(id,node_id,issuer_user_id,request_key,prior_fingerprint,csr_sha256,token_hash,ttl_seconds,expires_at) VALUES('r1',$1,'admin','k1',decode($2,'hex'),decode(repeat('11',32),'hex'),decode(repeat('12',32),'hex'),600,clock_timestamp()-interval '1 minute')`, node, curFP)
	if ev = read(); ev.RecoveriesOpen != 0 || checkDeadNodeEvidence(ev, m5Abandon()) != nil {
		t.Fatalf("an expired ticket counted: %+v", ev)
	}
	exec(`INSERT INTO node_certificate_recoveries(id,node_id,issuer_user_id,request_key,prior_fingerprint,csr_sha256,token_hash,ttl_seconds,expires_at) VALUES('r2',$1,'admin','k2',decode($2,'hex'),decode(repeat('13',32),'hex'),decode(repeat('14',32),'hex'),600,clock_timestamp()+interval '5 minutes')`, node, curFP)
	if ev = read(); ev.RecoveriesOpen != 1 || checkDeadNodeEvidence(ev, m5Abandon()) == nil {
		t.Fatalf("an open ticket did not count: %+v", ev)
	}
	exec(`DELETE FROM node_certificate_recoveries WHERE id='r2'`)
	// A consumed ticket inside its lifetime (review of #607): the recovery
	// already issued, so the certificates carry it; the ticket is not open.
	exec(`INSERT INTO node_certificate_recoveries(id,node_id,issuer_user_id,request_key,prior_fingerprint,csr_sha256,token_hash,ttl_seconds,expires_at,consumed_at,certificate_pem,ca_pem,new_fingerprint) VALUES('r3',$1,'admin','k3',decode($2,'hex'),decode(repeat('15',32),'hex'),decode(repeat('16',32),'hex'),600,clock_timestamp()+interval '5 minutes',clock_timestamp()-interval '1 minute','c','a',decode($2,'hex'))`, node, curFP)
	if ev = read(); ev.RecoveriesOpen != 0 || checkDeadNodeEvidence(ev, m5Abandon()) != nil {
		t.Fatalf("a consumed ticket counted: %+v", ev)
	}
	exec(`DELETE FROM node_certificate_recoveries WHERE id='r3'`)

	// A rotated certificate still valid (an overlap row) refuses.
	exec(`INSERT INTO node_certificates(fingerprint,node_id,serial,certificate_pem,not_before,not_after,status,overlap_until) VALUES(decode(repeat('ef',32),'hex'),$1,'3','new',clock_timestamp()-interval '1 minute',clock_timestamp()+interval '59 minutes','overlap',clock_timestamp()+interval '4 minutes')`, node)
	if ev = read(); ev.Unexpired != 1 || len(ev.Certificates) != 3 || ev.Certificates[2].Expired {
		t.Fatalf("a valid rotated certificate: %+v", ev)
	}
	if err = checkDeadNodeEvidence(ev, m5Abandon()); err == nil || !strings.Contains(err.Error(), "has not expired") {
		t.Fatalf("a valid rotated certificate: %v", err)
	}
	exec(`DELETE FROM node_certificates WHERE fingerprint=decode(repeat('ef',32),'hex')`)

	// The current certificate valid (the row's cert_not_after in the
	// future) refuses.
	exec(`UPDATE nodes SET cert_not_after=clock_timestamp()+interval '30 minutes' WHERE id=$1`, node)
	exec(`UPDATE node_certificates SET not_after=clock_timestamp()+interval '30 minutes' WHERE fingerprint=decode($1,'hex')`, curFP)
	if ev = read(); ev.CertExpired || ev.Unexpired != 1 {
		t.Fatalf("a valid current certificate: %+v", ev)
	}
	if err = checkDeadNodeEvidence(ev, m5Abandon()); err == nil || !strings.Contains(err.Error(), "has not expired") {
		t.Fatalf("a valid current certificate: %v", err)
	}
}
