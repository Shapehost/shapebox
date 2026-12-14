//go:build integration

package migrations

import (
	"crypto/sha256"
	"fmt"
	"testing"
)

func TestUpgradeIssuerMigrationFrom98(t *testing.T) {
	db, ctx := testDatabase(t)
	plan := migrationPlan()
	if len(plan) < 99 || plan[97].checksum != Version98SHA256 || Version98SHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(rebootCheckpointDeletedOwnerSQL))) ||
		plan[98].name != "node_service_upgrades" || plan[98].version != 99 || plan[98].checksum != fmt.Sprintf("%x", sha256.Sum256([]byte(nodeServiceUpgradesSQL))) {
		t.Fatal("upgrade migration identity")
	}
	if err := apply(ctx, db, plan[:98]); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO nodes(id,pool,cert_serial,cert_fingerprint,cert_not_before,cert_not_after)
 VALUES('legacy-node','old','serial',decode(repeat('de',32),'hex'),now(),now()+interval '1 hour')`); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := apply(ctx, db, plan[:99]); err != nil {
			t.Fatal(err)
		}
		var ok bool
		if err := db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM schema_migrations)=99 AND
 EXISTS (SELECT 1 FROM nodes WHERE id='legacy-node' AND pool='old') AND
 NOT EXISTS(TABLE node_upgrade_heads) AND NOT EXISTS(TABLE node_service_upgrades) AND NOT EXISTS(TABLE node_upgrade_outcomes)`).Scan(&ok); err != nil || !ok {
			t.Fatal("migration changed existing enrollment or synthesized authority", err)
		}
	}
}

func TestUpgradeUnresolvedIndexFrom99(t *testing.T) {
	db, ctx := testDatabase(t)
	plan := migrationPlan()
	if len(plan) < 100 || plan[98].checksum != Version99SHA256 || plan[99].version != 100 || plan[99].name != "node_upgrade_unresolved" || plan[99].checksum != fmt.Sprintf("%x", sha256.Sum256([]byte(nodeUpgradeUnresolvedSQL))) {
		t.Fatal("upgrade index migration identity")
	}
	if err := apply(ctx, db, plan[:99]); err != nil {
		t.Fatal(err)
	}
	if err := apply(ctx, db, plan[:100]); err != nil {
		t.Fatal(err)
	}
	var ok bool
	if err := db.QueryRowContext(ctx, `SELECT indisvalid AND indisready AND indislive AND NOT indisunique
 AND indrelid='node_upgrade_outcomes'::regclass
 AND pg_get_indexdef(indexrelid,1,true)='node_id'
 AND pg_get_indexdef(indexrelid,2,true)='install_receipt_sha256'
 AND pg_get_indexdef(indexrelid,3,true)='sequence'
 AND pg_get_expr(indpred,indrelid,true)='expired_at IS NULL AND voided_at IS NULL AND reported_at IS NULL'
 FROM pg_index WHERE indexrelid='node_upgrade_unresolved'::regclass`).Scan(&ok); err != nil || !ok {
		t.Fatal("unresolved upgrade index", err)
	}
}
