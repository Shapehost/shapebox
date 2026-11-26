//go:build integration

package migrations

import (
	"crypto/sha256"
	"fmt"
	"testing"
)

// nodeCertificateIssuerVersion is this migration's number. If another
// migration takes it first, renumber the file, its embed, its plan entry, the
// SHA256 constants and this constant.
const nodeCertificateIssuerVersion = 76

// TestNodeCertificateIssuerUpgrade applies the OPS-05 K2 migration to a
// database at the previous version holding an active, an overlap and a
// retired certificate. It backfills nothing and changes no row; the plan
// entry and checksum match the file; the column is then set only at insert.
func TestNodeCertificateIssuerUpgrade(t *testing.T) {
	db, ctx := testDatabase(t)
	plan := migrationPlan()
	v := nodeCertificateIssuerVersion
	if e := apply(ctx, db, plan[:v-1]); e != nil {
		t.Fatal(e)
	}
	for _, q := range []string{
		`INSERT INTO nodes(id,pool,cert_serial,cert_fingerprint,cert_not_before,cert_not_after) VALUES('node','lab','3',decode(repeat('03',32),'hex'),clock_timestamp()-interval '1 minute',clock_timestamp()+interval '1 hour')`,
		`INSERT INTO node_certificates(fingerprint,node_id,serial,certificate_pem,not_before,not_after,status) VALUES(decode(repeat('01',32),'hex'),'node','1','one',clock_timestamp()-interval '3 hours',clock_timestamp()-interval '2 hours','retired')`,
		`INSERT INTO node_certificates(fingerprint,node_id,serial,certificate_pem,not_before,not_after,status,overlap_until) VALUES(decode(repeat('02',32),'hex'),'node','2','two',clock_timestamp()-interval '1 minute',clock_timestamp()+interval '1 hour','overlap',clock_timestamp()+interval '5 minutes')`,
		`INSERT INTO node_certificates(fingerprint,node_id,serial,certificate_pem,not_before,not_after,status) VALUES(decode(repeat('03',32),'hex'),'node','3','three',clock_timestamp()-interval '1 minute',clock_timestamp()+interval '1 hour','active')`,
	} {
		if _, e := db.ExecContext(ctx, q); e != nil {
			t.Fatal(e)
		}
	}
	snapshot := func() string {
		var out string
		if e := db.QueryRowContext(ctx, `SELECT jsonb_agg(to_jsonb(c)-'issuer_sha256' ORDER BY c.fingerprint)::text FROM node_certificates c`).Scan(&out); e != nil {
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
			t.Fatal("upgrade changed node certificates")
		}
		if e := Verify(ctx, db); e != nil {
			t.Fatal(e)
		}
	}
	var backfilled int
	var checksum string
	if e := db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM node_certificates WHERE issuer_sha256 IS NOT NULL),(SELECT sha256 FROM schema_migrations WHERE version=$1)`, v).Scan(&backfilled, &checksum); e != nil {
		t.Fatal(e)
	}
	entry := plan[v-1]
	sum := fmt.Sprintf("%x", sha256.Sum256([]byte(nodeCertificateIssuerSQL)))
	if backfilled != 0 || entry.version != int64(v) || entry.name != "node_certificate_issuer" || entry.checksum != sum || checksum != sum {
		t.Fatal("upgraded schema or plan entry", backfilled, entry.version, entry.name)
	}
	if Version == int64(v) && SHA256 != sum {
		t.Fatal("SHA256 constant does not match the latest migration")
	}
	// Status changes go on; the issuer of a legacy row stays NULL.
	if _, e := db.ExecContext(ctx, `UPDATE node_certificates SET status='retired',overlap_until=NULL WHERE fingerprint=decode(repeat('02',32),'hex')`); e != nil {
		t.Fatal("status change on an upgraded row", e)
	}
	// A new row carries its issuer; a row may still be inserted without one
	// (a fixture or an older writer), and then keeps NULL.
	if _, e := db.ExecContext(ctx, `INSERT INTO node_certificates(fingerprint,node_id,serial,certificate_pem,not_before,not_after,status,issuer_sha256) VALUES(decode(repeat('04',32),'hex'),'node','4','four',clock_timestamp()-interval '1 minute',clock_timestamp()+interval '1 hour','retired',decode(repeat('aa',32),'hex'))`); e != nil {
		t.Fatal("insert with issuer", e)
	}
	if _, e := db.ExecContext(ctx, `UPDATE node_certificates SET status='retired' WHERE fingerprint=decode(repeat('04',32),'hex')`); e != nil {
		t.Fatal("status update of a row with an issuer", e)
	}
	for q, constraint := range map[string]string{
		// No backfill of a legacy row.
		`UPDATE node_certificates SET issuer_sha256=decode(repeat('aa',32),'hex') WHERE fingerprint=decode(repeat('03',32),'hex')`: "node_certificate_issuer_immutable",
		// No rewrite or clearing of a recorded issuer.
		`UPDATE node_certificates SET issuer_sha256=decode(repeat('bb',32),'hex') WHERE fingerprint=decode(repeat('04',32),'hex')`: "node_certificate_issuer_immutable",
		`UPDATE node_certificates SET issuer_sha256=NULL WHERE fingerprint=decode(repeat('04',32),'hex')`:                          "node_certificate_issuer_immutable",
		// The column is a SHA-256.
		`INSERT INTO node_certificates(fingerprint,node_id,serial,certificate_pem,not_before,not_after,status,issuer_sha256) VALUES(decode(repeat('05',32),'hex'),'node','5','five',clock_timestamp()-interval '1 minute',clock_timestamp()+interval '1 hour','retired',decode(repeat('aa',31),'hex'))`: "node_certificates_issuer_sha256_length",
	} {
		if _, e := db.ExecContext(ctx, q); !constraintNamed(e, constraint) {
			t.Fatalf("%s: want %s, got %v", q, constraint, e)
		}
	}
	var legacy, kept int
	if e := db.QueryRowContext(ctx, `SELECT count(*) FILTER (WHERE issuer_sha256 IS NULL),count(*) FILTER (WHERE issuer_sha256=decode(repeat('aa',32),'hex')) FROM node_certificates`).Scan(&legacy, &kept); e != nil || legacy != 3 || kept != 1 {
		t.Fatal("issuer values after refused updates", legacy, kept, e)
	}
}
