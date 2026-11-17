//go:build integration

package migrations

import (
	"database/sql"
	"testing"
)

// Upgrading to migration 59 assigns every existing tombstone to its source
// node as collector and gives started, uncollected collections a fresh lease,
// so a collection already running at upgrade cannot be reassigned at once.
func TestPublicationCollectionFollowupsUpgradeAssignsSourceCollectorAndLease(t *testing.T) {
	db, ctx := testDatabase(t)
	if e := apply(ctx, db, migrationPlan()[:58]); e != nil {
		t.Fatal(e)
	}
	var super bool
	if e := db.QueryRowContext(ctx, `SELECT rolsuper FROM pg_roles WHERE rolname=current_user`).Scan(&super); e != nil {
		t.Fatal(e)
	}
	if !super {
		// Seeding a publication graph by hand needs FK triggers disabled.
		t.Skip("upgrade fixture needs a disposable superuser test role")
	}
	tx, e := db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	seed := []string{
		`INSERT INTO nodes(id,pool,cert_serial,cert_fingerprint,cert_not_before,cert_not_after) VALUES('node-a','lab','1',decode(repeat('a',64),'hex'),clock_timestamp()-interval '1 hour',clock_timestamp()+interval '1 hour')`,
		`SET LOCAL session_replication_role=replica`,
		`INSERT INTO snapshot_publication_tombstones(operation_id,publication_id,project_id,node_id,requested_by,tombstoned_at,grace_until,next_check_at,collection_started_at,collection_attempts) VALUES
		 (repeat('1',32),repeat('a',32),'p','node-a','u',clock_timestamp()-interval '2 hours',clock_timestamp()-interval '1 hour',clock_timestamp()-interval '1 hour',NULL,0),
		 (repeat('2',32),repeat('b',32),'p','node-a','u',clock_timestamp()-interval '2 hours',clock_timestamp()-interval '1 hour',clock_timestamp()-interval '1 hour',clock_timestamp()-interval '30 minutes',1)`,
		`INSERT INTO snapshot_publication_tombstones(operation_id,publication_id,project_id,node_id,requested_by,tombstoned_at,grace_until,next_check_at,collection_started_at,collection_attempts,collected_at,collection,collection_sha256) VALUES
		 (repeat('3',32),repeat('c',32),'q','node-a','u',clock_timestamp()-interval '2 hours',clock_timestamp()-interval '1 hour',clock_timestamp()-interval '1 hour',clock_timestamp()-interval '50 minutes',1,clock_timestamp()-interval '40 minutes','{}',decode(repeat('c',64),'hex'))`,
	}
	for _, q := range seed {
		if _, e = tx.ExecContext(ctx, q); e != nil {
			t.Fatal(e)
		}
	}
	if e = tx.Commit(); e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 2; i++ {
		if e = Apply(ctx, db); e != nil {
			t.Fatal(e)
		}
	}
	rows, e := db.QueryContext(ctx, `SELECT operation_id,collector_node_id,collection_lease_until>clock_timestamp()+interval '50 minutes',collection_lease_until IS NULL FROM snapshot_publication_tombstones ORDER BY operation_id`)
	if e != nil {
		t.Fatal(e)
	}
	defer rows.Close()
	type row struct {
		collector       string
		leased, missing sql.NullBool
	}
	var got []row
	for rows.Next() {
		var op string
		var r row
		if e = rows.Scan(&op, &r.collector, &r.leased, &r.missing); e != nil {
			t.Fatal(e)
		}
		got = append(got, r)
	}
	if len(got) != 3 {
		t.Fatal("rows", got)
	}
	for _, r := range got {
		if r.collector != "node-a" {
			t.Fatal("collector not the source node", got)
		}
	}
	if !got[0].missing.Bool || !got[1].leased.Bool || !got[2].missing.Bool {
		t.Fatal("lease: unstarted none, started fresh, collected none", got)
	}
	// A started, uncollected collection can no longer lose its lease.
	if _, e = db.ExecContext(ctx, `UPDATE snapshot_publication_tombstones SET collection_lease_until=NULL WHERE operation_id=repeat('2',32)`); e == nil {
		t.Fatal("lease constraint missing")
	}
	var assignments int
	if e = db.QueryRowContext(ctx, `SELECT count(*) FROM snapshot_publication_collection_assignments`).Scan(&assignments); e != nil || assignments != 0 {
		t.Fatal("upgrade invented assignments", assignments, e)
	}
}
