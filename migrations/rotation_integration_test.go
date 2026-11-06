//go:build integration

package migrations

import "testing"

func TestRotationUpgradeBackfillsAndPreservesNodes(t *testing.T) {
	db, ctx := testDatabase(t)
	prior := []migration{{1, "operations", Version1SHA256, operationsSQL}, {2, "operation_transitions", Version2SHA256, transitionsSQL}, {3, "auth", Version3SHA256, authSQL}, {4, "node_enrollment", Version4SHA256, enrollmentSQL}}
	if err := apply(ctx, db, prior); err != nil {
		t.Fatal(err)
	}
	_, err := db.ExecContext(ctx, `INSERT INTO auth_users(id,email,password_hash) VALUES('issuer','issuer@example.test','unused');
 INSERT INTO nodes(id,pool,state,cert_serial,cert_fingerprint,cert_not_before,cert_not_after,last_sequence)
 SELECT id,'lab',state,id,decode(repeat(h,32),'hex'),clock_timestamp()-interval '1 minute',clock_timestamp()+interval '1 hour',19 FROM (VALUES('live','Validating','ab'),('revoked','Revoked','cd')) v(id,state,h);
 INSERT INTO enrollment_tickets(id,pool,issuer_user_id,idempotency_key,requested_ttl_seconds,token_hash,expires_at,consumed_at,node_id,csr_sha256,certificate_pem,certificate_der,ca_pem)
 SELECT id,'lab','issuer',id,600,cert_fingerprint,clock_timestamp()+interval '1 minute',clock_timestamp(),id,cert_fingerprint,convert_to('public-'||id,'UTF8'),convert_to('der','UTF8'),convert_to('ca','UTF8') FROM nodes;`)
	if err != nil {
		t.Fatal(err)
	}
	if err = Apply(ctx, db); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"live", "revoked"} {
		var status, pem string
		var sequence int64
		err = db.QueryRowContext(ctx, `SELECT c.status,convert_from(c.certificate_pem,'UTF8'),n.last_sequence FROM nodes n JOIN node_certificates c ON c.fingerprint=n.cert_fingerprint WHERE n.id=$1`, id).Scan(&status, &pem, &sequence)
		expected := "active"
		if id == "revoked" {
			expected = "retired"
		}
		if err != nil || status != expected || pem != "public-"+id || sequence != 19 {
			t.Fatalf("backfill %s: %s %s %d %v", id, status, pem, sequence, err)
		}
	}
	if err = Apply(ctx, db); err != nil {
		t.Fatal(err)
	}
	if _, err = db.ExecContext(ctx, `INSERT INTO node_certificates SELECT decode(repeat('ef',32),'hex'),node_id,serial,certificate_pem,not_before,not_after,'active',NULL,created_at FROM node_certificates WHERE node_id='live'`); err == nil {
		t.Fatal("accepted duplicate active certificate")
	}
	if _, err = db.ExecContext(ctx, `INSERT INTO node_rotation_receipts(node_id,rotation_key,old_fingerprint,new_fingerprint,csr_sha256,certificate_pem,ca_pem) VALUES('live','cross-node',decode(repeat('ab',32),'hex'),decode(repeat('cd',32),'hex'),decode(repeat('ef',32),'hex'),'cert','ca')`); err == nil {
		t.Fatal("accepted cross-node receipt")
	}
}

func TestRotationUpgradeMissingCertificateRollsBack(t *testing.T) {
	db, ctx := testDatabase(t)
	prior := []migration{{1, "operations", Version1SHA256, operationsSQL}, {2, "operation_transitions", Version2SHA256, transitionsSQL}, {3, "auth", Version3SHA256, authSQL}, {4, "node_enrollment", Version4SHA256, enrollmentSQL}}
	if err := apply(ctx, db, prior); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO nodes(id,pool,cert_serial,cert_fingerprint,cert_not_before,cert_not_after) VALUES('missing','lab','1',decode(repeat('ab',32),'hex'),clock_timestamp(),clock_timestamp()+interval '1 hour')`); err != nil {
		t.Fatal(err)
	}
	if err := Apply(ctx, db); err == nil {
		t.Fatal("accepted missing original certificate")
	}
	var count int
	var absent bool
	if err := db.QueryRowContext(ctx, `SELECT count(*),to_regclass('node_certificates') IS NULL FROM schema_migrations`).Scan(&count, &absent); err != nil || count != 4 || !absent {
		t.Fatalf("upgrade was not atomic: %d %t %v", count, absent, err)
	}
}
