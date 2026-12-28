//go:build integration

package migrations

import (
	"bytes"
	"errors"
	"testing"
)

func TestUpgradeHeartbeatMigration(t *testing.T) {
	db, ctx := testDatabase(t)
	plan := migrationPlan()[:110]
	if plan[108].checksum != Version109SHA256 || plan[109].name != "upgrade_heartbeat" {
		t.Fatal("wrong upgrade heartbeat migration identity")
	}
	if err := apply(ctx, db, plan[:6]); err != nil {
		t.Fatal(err)
	}
	seedQualifiedNode(t, ctx, db)
	if err := apply(ctx, db, plan[:109]); err != nil {
		t.Fatal(err)
	}
	if err := apply(ctx, db, plan); err != nil {
		t.Fatal(err)
	}
	check := func(want []byte) {
		t.Helper()
		var got []byte
		var exposed bool
		if err := db.QueryRowContext(ctx, `SELECT n.upgrade_heartbeat, to_jsonb(v) ? 'upgrade_heartbeat'
 FROM nodes n JOIN node_inventory v ON n.id=v.id WHERE n.id='upgrade-node'`).Scan(&got, &exposed); err != nil {
			t.Fatal(err)
		}
		if exposed || (got == nil) != (want == nil) || !bytes.Equal(got, want) {
			t.Fatal("unexpected observation or inventory exposure")
		}
	}
	check(nil)
	const update = `UPDATE nodes SET upgrade_heartbeat=$1 WHERE id='upgrade-node'`
	for _, size := range []int{0, 48, 50} {
		if _, err := db.ExecContext(ctx, update, make([]byte, size)); sqlState(err) != "23514" {
			t.Fatalf("size %d expected check violation, got %v", size, err)
		}
	}
	value := bytes.Repeat([]byte{1}, 49)
	if _, err := db.ExecContext(ctx, update, value); err != nil {
		t.Fatal(err)
	}
	if err := apply(ctx, db, plan); err != nil {
		t.Fatal(err)
	}
	check(value)
	if err := apply(ctx, db, plan[:109]); !errors.Is(err, ErrUnknownVersion) {
		t.Fatal("prior binary accepted newer ledger", err)
	}
	if _, err := db.ExecContext(ctx, update, nil); err != nil {
		t.Fatal(err)
	}
	check(nil)
}
