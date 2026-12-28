//go:build integration

package migrations

import (
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

// TestQualificationRetentionUpgradePreservesHistory upgrades a version-68
// schema whose node is at the old 1,024 lifetime cap (and past it). Migration
// 69 adds no row, changes no row and prunes nothing: the first prune runs in
// the node's next challenge. It then refuses a tombstoned key in the
// database.
func TestQualificationRetentionUpgradePreservesHistory(t *testing.T) {
	db, ctx := testDatabase(t)
	if e := apply(ctx, db, migrationPlan()[:68]); e != nil {
		t.Fatal(e)
	}
	seed := []string{
		`INSERT INTO nodes(id,pool,cert_serial,cert_fingerprint,cert_not_before,cert_not_after,last_sequence,capabilities) VALUES('existing','lab','1',decode(repeat('ab',32),'hex'),clock_timestamp(),clock_timestamp()+interval '1 hour',7,'{"os":"linux"}')`,
		`INSERT INTO node_qualifications(id,node_id,request_key,epoch,generation_sha256,issued_at,expires_at,receipt_sha256,receipt,accepted_at,valid_until)
 SELECT md5('id'||i),'existing',md5('key'||i),1,repeat('a',64),t,t+interval '5 minutes',md5('r'||i)||md5('s'||i),'{"host_generation":{"boot_id":"x"}}',t+interval '16 seconds',t+interval '15 minutes 16 seconds'
 FROM generate_series(1,1100) i, LATERAL (SELECT clock_timestamp()-(1100-i)*interval '867 seconds' AS t) x`,
		`UPDATE nodes SET qualification_epoch=1,reported_generation=repeat('a',64),qualification_id=md5('id1100'),qualification_valid_until=clock_timestamp()+interval '15 minutes' WHERE id='existing'`,
	}
	for _, q := range seed {
		if _, e := db.ExecContext(ctx, q); e != nil {
			t.Fatal(e)
		}
	}
	snapshot := func() string {
		var out string
		if e := db.QueryRowContext(ctx, `SELECT (SELECT jsonb_agg(to_jsonb(q) ORDER BY q.id)::text FROM node_qualifications q)||(SELECT (jsonb_build_object('upgrade_heartbeat',NULL) || to_jsonb(n))::text FROM nodes n WHERE id='existing')`).Scan(&out); e != nil {
			t.Fatal(e)
		}
		return out
	}
	before := snapshot()
	if e := Apply(ctx, db); e != nil {
		t.Fatal(e)
	}
	if after := snapshot(); after != before {
		t.Fatal("upgrade changed qualification history")
	}
	var tombstones int
	if e := db.QueryRowContext(ctx, `SELECT count(*) FROM node_qualification_tombstones`).Scan(&tombstones); e != nil || tombstones != 0 {
		t.Fatal("upgrade manufactured tombstones", tombstones, e)
	}
	if e := Apply(ctx, db); e != nil {
		t.Fatal("upgrade replay", e)
	}
	// One move into a tombstone, then the key is refused.
	if _, e := db.ExecContext(ctx, `WITH d AS (DELETE FROM node_qualifications WHERE id=md5('id1') RETURNING *) INSERT INTO node_qualification_tombstones(id,node_id,request_key,epoch,generation_sha256,receipt_sha256,issued_at,expires_at,accepted_at,valid_until) SELECT id,node_id,request_key,epoch,generation_sha256,receipt_sha256,issued_at,expires_at,accepted_at,valid_until FROM d`); e != nil {
		t.Fatal(e)
	}
	if _, e := db.ExecContext(ctx, `INSERT INTO node_qualifications(id,node_id,request_key,epoch,generation_sha256) VALUES(md5('fresh'),'existing',md5('key1'),1,repeat('a',64))`); !tombstonedKeyError(e) {
		t.Fatal("tombstoned key reinserted", e)
	}
	// The current row cannot become a tombstone: the nodes FK refuses.
	if _, e := db.ExecContext(ctx, `WITH d AS (DELETE FROM node_qualifications WHERE id=md5('id1100') RETURNING *) INSERT INTO node_qualification_tombstones(id,node_id,request_key,epoch,generation_sha256,receipt_sha256,issued_at,expires_at,accepted_at,valid_until) SELECT id,node_id,request_key,epoch,generation_sha256,receipt_sha256,issued_at,expires_at,accepted_at,valid_until FROM d`); e == nil {
		t.Fatal("current qualification removed")
	}
}

func tombstonedKeyError(e error) bool {
	var pg *pgconn.PgError
	return errors.As(e, &pg) && pg.Code == "23505" && pg.ConstraintName == "node_qualification_key_tombstoned"
}
