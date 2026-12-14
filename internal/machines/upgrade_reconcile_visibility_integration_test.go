//go:build integration

package machines

import (
	"errors"
	"os"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestUpgradeReconcileInventoryOrphans(t *testing.T) {
	for _, child := range []string{"grant without head", "outcome without grant"} {
		t.Run(child, func(t *testing.T) {
			db, ctx, actor, pin, _, p := upgradeInstallationFixture(t, false)
			source := upgradeRestoreSource{BackupManifestSHA256: upgradeHistoryHash([]byte("backup")), TrustedKeyID: pin.KeyID}
			if err := db.QueryRowContext(ctx, "SELECT current_schema()").Scan(&source.Schema); err != nil {
				t.Fatal(err)
			}
			inv := upgradeRestoreInventory{Source: source, Installations: []upgradeRestoreInstallation{}}
			if got, err := reconcileUpgradeInventory(ctx, db, source, inv); err != nil || got != (upgradeRestoreCounts{}) {
				t.Fatal("empty fixture", got, err)
			}
			// Model an incomplete restore in the disposable schema. Suppress
			// foreign key checks only while seeding, leaving every trigger
			// enabled for the actual read. Both cases have zero heads.
			tx, err := db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			if _, err := tx.ExecContext(ctx, "SET LOCAL session_replication_role=replica"); err != nil {
				t.Fatal(err)
			}
			if child == "grant without head" {
				// Include its outcome so only the grant-to-head join can fail.
				if _, err := tx.ExecContext(ctx, `INSERT INTO node_service_upgrades
 (node_id,install_receipt_sha256,sequence,grant_id,admin_id,request_key_sha256,request_sha256,
 parent_sha256,canonical_entry,envelope,envelope_sha256,generation_sha256,manifest_sha256,policy_id,issued_at,expires_at)
 VALUES($1,decode($2,'hex'),1,$3,$4,sha256('request'),sha256('inputs'),decode($5,'hex'),
 'entry','grant',sha256('grant'),sha256('generation'),sha256('manifest'),$6,now(),now()+interval '10 minutes')`,
					p.NodeID, pin.InstallSHA256, p.ID, actor, pin.HeadSHA256, p.PolicyID); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO node_upgrade_outcomes(node_id,install_receipt_sha256,sequence)
 VALUES($1,decode($2,'hex'),1)`, p.NodeID, pin.InstallSHA256); err != nil {
				t.Fatal(err)
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
			got, err := reconcileUpgradeInventory(ctx, db, source, inv)
			if !errors.Is(err, ErrConflict) || got != (upgradeRestoreCounts{}) {
				t.Fatal("orphaned history accepted", got, err)
			}
		})
	}
}

func TestUpgradeReconcileInventoryRowSecurity(t *testing.T) {
	db, ctx, _, pin, _, _ := upgradeInstallationFixture(t, true)
	source := upgradeRestoreSource{BackupManifestSHA256: upgradeHistoryHash([]byte("backup")), TrustedKeyID: pin.KeyID}
	if err := db.QueryRowContext(ctx, "SELECT current_schema()").Scan(&source.Schema); err != nil {
		t.Fatal(err)
	}
	// The built-in reader can select every table but cannot bypass a
	// row policy. Use a separate pool so every reader gets the same role.
	cfg, err := pgx.ParseConfig(os.Getenv("SHAPEBOX_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal("invalid fixture database configuration")
	}
	cfg.RuntimeParams["search_path"] = source.Schema
	cfg.RuntimeParams["role"] = "pg_read_all_data"
	reader := stdlib.OpenDB(*cfg)
	defer reader.Close()
	visible := func(want int) {
		t.Helper()
		var count int
		if err := reader.QueryRowContext(ctx, "SELECT count(*) FROM node_upgrade_heads").Scan(&count); err != nil || count != want {
			t.Fatalf("reader sees %d heads, want %d: %v", count, want, err)
		}
	}
	visible(1)
	if _, err := db.ExecContext(ctx, "ALTER TABLE node_upgrade_heads ENABLE ROW LEVEL SECURITY"); err != nil {
		t.Fatal(err)
	}
	visible(0)
	inv := upgradeRestoreInventory{Source: source, Installations: []upgradeRestoreInstallation{}}
	got, err := reconcileUpgradeInventory(ctx, reader, source, inv)
	var pg *pgconn.PgError
	if !errors.As(err, &pg) || pg.Code != "42501" || got != (upgradeRestoreCounts{}) {
		t.Fatal("expected row security refusal", got, err)
	}
	visible(0)
}
