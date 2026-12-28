//go:build integration

package migrations

import "testing"

func TestNodeCertificateRecoveryUpgradePreservesVersion40(t *testing.T) {
	db, ctx := testDatabase(t)
	if e := apply(ctx, db, migrationPlan()[:40]); e != nil {
		t.Fatal(e)
	}
	for _, q := range []string{
		`INSERT INTO nodes(id,pool,cert_serial,cert_fingerprint,cert_not_before,cert_not_after) VALUES('node','lab','old',decode(repeat('ab',32),'hex'),clock_timestamp()-interval '2 hours',clock_timestamp()-interval '1 hour')`,
		`INSERT INTO node_certificates(fingerprint,node_id,serial,certificate_pem,not_before,not_after,status) VALUES(decode(repeat('ab',32),'hex'),'node','old','old',clock_timestamp()-interval '2 hours',clock_timestamp()-interval '1 hour','retired'),(decode(repeat('cd',32),'hex'),'node','new','new',clock_timestamp()-interval '1 hour',clock_timestamp()+interval '1 hour','active')`,
		`INSERT INTO node_rotation_receipts(node_id,rotation_key,old_fingerprint,new_fingerprint,csr_sha256,certificate_pem,ca_pem) VALUES('node','pending',decode(repeat('ab',32),'hex'),decode(repeat('cd',32),'hex'),decode(repeat('ef',32),'hex'),'new','ca')`,
	} {
		if _, e := db.ExecContext(ctx, q); e != nil {
			t.Fatal(e)
		}
	}
	snapshot := func() [3]string {
		var out [3]string
		for i, table := range []string{"nodes", "node_certificates", "node_rotation_receipts"} {
			row := `to_jsonb(r)-'superseded_at'-'issuer_sha256'`
			if table == "nodes" {
				// Version 40 has no registration. An upgrade must leave it NULL.
				row = `jsonb_build_object('upgrade_heartbeat',NULL) || (` + row + `)`
			}
			if e := db.QueryRowContext(ctx, `SELECT jsonb_agg(v ORDER BY v::text)::text FROM (SELECT `+row+` AS v FROM `+table+` r) snapshot`).Scan(&out[i]); e != nil {
				t.Fatal(e)
			}
		}
		return out
	}
	before := snapshot()
	for i := 0; i < 2; i++ {
		if e := Apply(ctx, db); e != nil {
			t.Fatal(e)
		}
		if snapshot() != before {
			t.Fatal("upgrade changed identity or rotation history")
		}
		if e := Verify(ctx, db); e != nil {
			t.Fatal(e)
		}
	}
	var count int
	if e := db.QueryRowContext(ctx, `SELECT count(*) FROM node_certificate_recoveries`).Scan(&count); e != nil || count != 0 {
		t.Fatal("upgrade fabricated recovery", e)
	}
	if e := db.QueryRowContext(ctx, `SELECT count(*) FROM node_rotation_receipts WHERE acknowledged_at IS NOT NULL OR superseded_at IS NOT NULL`).Scan(&count); e != nil || count != 0 {
		t.Fatal("upgrade acknowledged or superseded pending rotation", e)
	}
	if _, e := db.ExecContext(ctx, `INSERT INTO node_rotation_receipts SELECT node_id,'other',old_fingerprint,new_fingerprint,csr_sha256,certificate_pem,ca_pem,created_at,acknowledged_at,superseded_at FROM node_rotation_receipts WHERE rotation_key='pending'`); e == nil {
		t.Fatal("pending rotation uniqueness lost")
	}
}
