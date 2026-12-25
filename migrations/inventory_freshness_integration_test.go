//go:build integration

package migrations

import (
	"errors"
	"testing"
)

func TestInventoryFreshnessMigration(t *testing.T) {
	db, ctx := testDatabase(t)
	plan := migrationPlan()[:109]
	if plan[107].checksum != Version108SHA256 || plan[108].name != "inventory_freshness" {
		t.Fatal("wrong inventory migration identity")
	}
	if err := apply(ctx, db, plan[:6]); err != nil {
		t.Fatal(err)
	}
	seedQualifiedNode(t, ctx, db)
	if err := apply(ctx, db, plan[:108]); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, "UPDATE nodes SET last_heartbeat_at=clock_timestamp()+interval '1 hour' WHERE id='upgrade-node'"); err != nil {
		t.Fatal(err)
	}
	// Compare view identity and grants as well as the original persisted evidence.
	snapshot := func(current bool) string {
		t.Helper()
		var got bool
		var records string
		err := db.QueryRowContext(ctx, `SELECT v.linux_smoke_current,
   jsonb_build_array(to_jsonb(n),to_jsonb(q),
   (SELECT jsonb_agg(jsonb_build_array(oid,relowner,relacl) ORDER BY oid) FROM pg_class
    WHERE oid IN ('node_inventory'::regclass,'machine_runtime_inventory'::regclass)))::text
   FROM nodes n JOIN node_qualifications q ON q.id=n.qualification_id
   JOIN node_inventory v ON n.id=v.id WHERE n.id='upgrade-node'`).Scan(&got, &records)
		if err != nil || got != current {
			t.Fatal("unexpected qualification freshness", got, err)
		}
		return records
	}
	before := snapshot(true)
	for i := 0; i < 2; i++ {
		if err := apply(ctx, db, plan); err != nil {
			t.Fatal(err)
		}
		if snapshot(false) != before || ledgerCount(t, ctx, db) != 109 {
			t.Fatal("migration or replay changed records or view identities")
		}
	}
	if err := apply(ctx, db, plan[:108]); !errors.Is(err, ErrUnknownVersion) {
		t.Fatal("prior binary accepted newer ledger", err)
	}
	if _, err := db.ExecContext(ctx, "UPDATE nodes SET last_heartbeat_at=clock_timestamp() WHERE id='upgrade-node'"); err != nil {
		t.Fatal(err)
	}
	snapshot(true)
}
