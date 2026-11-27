//go:build integration

package migrations

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
)

// publicationCredentialHoldersVersion is this migration's number. If another
// migration takes it first, renumber the file and this constant together.
const publicationCredentialHoldersVersion = 81

// SNP-06/SNP-13 S1/S2 (migration 0081): the holder table and its guards, the
// nullable reported role, and the named assignment disposition CHECK. A report
// written before the migration keeps its identity and reports no role.
func TestPublicationCredentialHoldersMigration(t *testing.T) {
	db, ctx := testDatabase(t)
	plan := migrationPlan()
	v := publicationCredentialHoldersVersion
	if plan[v-1].name != "publication_credential_holders" || plan[v-1].checksum != fmt.Sprintf("%x", sha256.Sum256([]byte(publicationCredentialHoldersSQL))) {
		t.Fatalf("migration %d is %q", v, plan[v-1].name)
	}
	if e := apply(ctx, db, plan[:v-1]); e != nil {
		t.Fatal(e)
	}
	for _, q := range []string{
		`INSERT INTO nodes(id,pool,cert_serial,cert_fingerprint,cert_not_before,cert_not_after) VALUES('node','lab','serial',decode(repeat('ab',32),'hex'),clock_timestamp(),clock_timestamp()+interval '1 hour')`,
		`INSERT INTO nodes(id,pool,cert_serial,cert_fingerprint,cert_not_before,cert_not_after) VALUES('other','lab','serial2',decode(repeat('cd',32),'hex'),clock_timestamp(),clock_timestamp()+interval '1 hour')`,
		`INSERT INTO snapshot_publication_collector_reports(node_id,backend_id,backend_config_sha256,backend_scope,reported_at) VALUES('node','backend',repeat('a',64),'local',clock_timestamp())`,
	} {
		if _, e := db.ExecContext(ctx, q); e != nil {
			t.Fatalf("seed: %v\n%s", e, q)
		}
	}
	for i := 0; i < 2; i++ {
		if e := Apply(ctx, db); e != nil {
			t.Fatal(e)
		}
	}
	var role *string
	if e := db.QueryRowContext(ctx, `SELECT credential_role FROM snapshot_publication_collector_reports WHERE node_id='node'`).Scan(&role); e != nil || role != nil {
		t.Fatalf("existing report changed: role %v %v", role, e)
	}
	// The unnamed 0059 disposition CHECK is replaced by a named one that also
	// allows source_not_collector (slice S4 writes it).
	var checks []string
	rows, e := db.QueryContext(ctx, `SELECT conname||' '||pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid='snapshot_publication_collection_assignments'::regclass AND contype='c' AND pg_get_constraintdef(oid) LIKE '%disposition%' ORDER BY conname`)
	if e != nil {
		t.Fatal(e)
	}
	for rows.Next() {
		var c string
		if e = rows.Scan(&c); e != nil {
			t.Fatal(e)
		}
		checks = append(checks, c)
	}
	rows.Close()
	if len(checks) != 1 || !strings.HasPrefix(checks[0], "snapshot_publication_collection_assignments_disposition CHECK") || !strings.Contains(checks[0], "source_not_collector") || !strings.Contains(checks[0], "source_revoked") || !strings.Contains(checks[0], "source_declared_lost") {
		t.Fatalf("disposition checks %q", checks)
	}
	var holders int
	if e := db.QueryRowContext(ctx, `SELECT count(*) FROM snapshot_publication_credential_holders`).Scan(&holders); e != nil || holders != 0 {
		t.Fatalf("backfilled holders %d %v", holders, e)
	}
	holder := func(id, node, role string) string {
		return fmt.Sprintf(`INSERT INTO snapshot_publication_credential_holders(id,node_id,backend_id,backend_config_sha256,backend_scope,role,granted_by,granted_at) VALUES(repeat('%s',32),'%s','backend',repeat('a',64),'local','%s','admin',clock_timestamp())`, id, node, role)
	}
	for _, q := range []string{
		holder("a", "node", "collector"),
		holder("b", "other", "publisher"),
		`UPDATE snapshot_publication_collector_reports SET credential_role='collector'`,
		`UPDATE snapshot_publication_collector_reports SET credential_role=NULL`,
	} {
		if _, e := db.ExecContext(ctx, q); e != nil {
			t.Fatalf("%s: %v", q, e)
		}
	}
	refused := map[string]string{
		holder("c", "node", "publisher"):                                                                                                       "snapshot_publication_credential_holders_live",
		holder("d", "node", "owner"):                                                                                                           "snapshot_publication_credential_holders_role",
		holder("e", "missing", "collector"):                                                                                                    "snapshot_publication_credential_holders_node",
		strings.Replace(holder("f", "other", "collector"), "'local'", "'remote'", 1):                                                           "snapshot_publication_credential_holders_scope",
		strings.Replace(holder("f", "other", "collector"), "repeat('a',64)", "'abc'", 1):                                                       "snapshot_publication_credential_holders_config",
		strings.Replace(holder("f", "other", "collector"), "'backend'", "'bad id'", 1):                                                         "snapshot_publication_credential_holders_backend_id",
		strings.Replace(holder("f", "other", "collector"), "repeat('f',32)", "'short'", 1):                                                     "snapshot_publication_credential_holders_id",
		`UPDATE snapshot_publication_credential_holders SET revoked_at=clock_timestamp() WHERE node_id='node'`:                                 "snapshot_publication_credential_holders_revocation",
		`UPDATE snapshot_publication_credential_holders SET revoked_by='admin',revoked_at=granted_at-interval '1 second' WHERE node_id='node'`: "snapshot_publication_credential_holders_revocation",
		`UPDATE snapshot_publication_credential_holders SET rotated_by='admin' WHERE node_id='node'`:                                           "snapshot_publication_credential_holders_rotation",
		`UPDATE snapshot_publication_credential_holders SET role='publisher' WHERE node_id='node'`:                                             "snapshot_publication_credential_holders_immutable",
		`UPDATE snapshot_publication_credential_holders SET backend_config_sha256=repeat('b',64) WHERE node_id='node'`:                         "snapshot_publication_credential_holders_immutable",
		`UPDATE snapshot_publication_credential_holders SET node_id='other' WHERE node_id='node'`:                                              "snapshot_publication_credential_holders_immutable",
		`UPDATE snapshot_publication_credential_holders SET granted_by='other' WHERE node_id='node'`:                                           "snapshot_publication_credential_holders_immutable",
		`DELETE FROM snapshot_publication_credential_holders`:                                                                                  "snapshot_publication_credential_holders_kept",
		`TRUNCATE snapshot_publication_credential_holders`:                                                                                     "snapshot_publication_credential_holders_kept",
		`UPDATE snapshot_publication_collector_reports SET credential_role='owner'`:                                                            "snapshot_publication_collector_reports_credential_role",
	}
	for q, constraint := range refused {
		_, e := db.ExecContext(ctx, q)
		if e == nil || !strings.Contains(fmt.Sprintf("%v %#v", e, e), constraint) {
			t.Errorf("%s: %v, want %s", q, e, constraint)
		}
	}
	// A withdrawal and a rotation mark are each written once; after the
	// withdrawal, a new live row for the same node and identity is allowed.
	for _, q := range []string{
		`UPDATE snapshot_publication_credential_holders SET revoked_by='admin',revoked_at=clock_timestamp() WHERE node_id='node'`,
		`UPDATE snapshot_publication_credential_holders SET rotated_by='admin',rotated_at=clock_timestamp() WHERE node_id='node'`,
		holder("c", "node", "publisher"),
	} {
		if _, e := db.ExecContext(ctx, q); e != nil {
			t.Fatalf("%s: %v", q, e)
		}
	}
	for _, q := range []string{
		`UPDATE snapshot_publication_credential_holders SET revoked_at=clock_timestamp() WHERE id=repeat('a',32)`,
		`UPDATE snapshot_publication_credential_holders SET revoked_by=NULL,revoked_at=NULL WHERE id=repeat('a',32)`,
		`UPDATE snapshot_publication_credential_holders SET rotated_by='other' WHERE id=repeat('a',32)`,
	} {
		if _, e := db.ExecContext(ctx, q); e == nil || !strings.Contains(fmt.Sprintf("%v %#v", e, e), "snapshot_publication_credential_holders_immutable") {
			t.Errorf("%s: %v", q, e)
		}
	}
}
