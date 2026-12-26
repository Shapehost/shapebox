//go:build integration

package migrations

import (
	"testing"
)

// TestPublicationJournalRetentionUpgradeAddsOnlyEmptyTables upgrades a
// version-69 schema. Migration 70 adds three empty tables and their guards;
// it changes no row, and replaying Apply is a no-op.
func TestPublicationJournalRetentionUpgradeAddsOnlyEmptyTables(t *testing.T) {
	db, ctx := testDatabase(t)
	if e := apply(ctx, db, migrationPlan()[:69]); e != nil {
		t.Fatal(e)
	}
	if _, e := db.ExecContext(ctx, `INSERT INTO nodes(id,pool,cert_serial,cert_fingerprint,cert_not_before,cert_not_after,last_sequence,capabilities) VALUES('existing','lab','1',decode(repeat('ab',32),'hex'),clock_timestamp(),clock_timestamp()+interval '1 hour',7,'{"os":"linux"}')`); e != nil {
		t.Fatal(e)
	}
	snapshot := func() string {
		var out string
		if e := db.QueryRowContext(ctx, `SELECT (jsonb_build_object('upgrade_heartbeat',NULL) || to_jsonb(n))::text FROM nodes n WHERE id='existing'`).Scan(&out); e != nil {
			t.Fatal(e)
		}
		return out
	}
	before := snapshot()
	if e := Apply(ctx, db); e != nil {
		t.Fatal(e)
	}
	if after := snapshot(); after != before {
		t.Fatal("upgrade changed a row")
	}
	for _, table := range []string{"snapshot_publication_journal_retirements", "snapshot_publication_cancellation_refusals", "snapshot_publication_collector_reports"} {
		var n int
		if e := db.QueryRowContext(ctx, `SELECT count(*) FROM `+table).Scan(&n); e != nil || n != 0 {
			t.Fatal("upgrade manufactured rows", table, n, e)
		}
	}
	if e := Apply(ctx, db); e != nil {
		t.Fatal("upgrade replay", e)
	}
	// The guards are installed: a retirement for no settled publication, and
	// a TRUNCATE of the (empty) table, are refused by the database.
	if _, e := db.ExecContext(ctx, `INSERT INTO snapshot_publication_journal_retirements(publication_id,node_id,command_sha256,outcome,receipt_sha256) VALUES(repeat('a',32),'existing',repeat('b',64),'released',decode(repeat('cd',32),'hex'))`); e == nil {
		t.Fatal("retirement without a publication accepted")
	}
	if _, e := db.ExecContext(ctx, `TRUNCATE snapshot_publication_journal_retirements`); e == nil {
		t.Fatal("retirement history truncated")
	}
	// A collector report names either a whole identity or none.
	if _, e := db.ExecContext(ctx, `INSERT INTO snapshot_publication_collector_reports(node_id,backend_id,reported_at) VALUES('existing','lab-store',clock_timestamp())`); e == nil {
		t.Fatal("partial collector identity accepted")
	}
	if _, e := db.ExecContext(ctx, `INSERT INTO snapshot_publication_collector_reports(node_id,reported_at) VALUES('existing',clock_timestamp())`); e != nil {
		t.Fatal("unreported identity refused", e)
	}
}
