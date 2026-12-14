//go:build integration

package machines

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestUpgradeReconcileReceiptMigrationDrift(t *testing.T) {
	db, ctx, _, pin, signer, p := upgradeInstallationFixture(t, true)
	store := NewStoreWithSigner(db, signer)
	cfg, ca, r := upgradeRecoveryFixture(t, signer)
	if err := db.QueryRowContext(ctx, "SELECT current_schema()").Scan(&r.Schema); err != nil {
		t.Fatal(err)
	}
	writeUpgradeReceipt(t, cfg, r)
	j := upgradeRestoreJournal{p.NodeID, pin.InstallSHA256, pin.InstallSHA256, true, []upgradeRestoreAttempt{}}
	inv := upgradeRestoreInventory{upgradeRestoreSource{r.BackupManifestSHA256, r.Schema, pin.KeyID}, []upgradeRestoreInstallation{{p.NodeID, pin, j}}}
	review := func() error {
		counts, err := store.reconcileUpgradeReceipt(ctx, cfg, ca, nil, inv)
		if counts != (upgradeRestoreCounts{}) {
			return errors.New("unexpected grants")
		}
		return err
	}
	// Pause exactly at the inventory read, after the migration prefix was
	// checked. Its AccessShareLock must still belong to that same backend.
	writer := upgradeMaintenanceTx(t, db, ctx)
	defer writer.Rollback()
	if _, err := writer.ExecContext(ctx, "LOCK TABLE node_upgrade_heads IN ACCESS EXCLUSIVE MODE"); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- review() }()
	wait, stop := context.WithTimeout(ctx, 10*time.Second)
	defer stop()
	for {
		var blocked, held bool
		err := writer.QueryRowContext(wait, `SELECT count(*)>0,COALESCE(bool_and(EXISTS(
 SELECT FROM pg_catalog.pg_locks ledger WHERE ledger.pid=waiting.pid
 AND ledger.relation='schema_migrations'::regclass AND ledger.mode='AccessShareLock' AND ledger.granted)),false)
 FROM pg_catalog.pg_locks waiting WHERE waiting.relation='node_upgrade_heads'::regclass
 AND NOT waiting.granted AND pg_backend_pid()=ANY(pg_blocking_pids(waiting.pid))`).Scan(&blocked, &held)
		if err != nil {
			t.Fatal(err)
		}
		if blocked {
			if !held {
				t.Fatal("inventory transaction lost its migration snapshot")
			}
			break
		}
		select {
		case err := <-done:
			t.Fatal("inventory did not wait for writer", err)
		case <-time.After(10 * time.Millisecond):
		}
	}
	if _, err := writer.ExecContext(ctx, "UPDATE schema_migrations SET sha256=repeat('0',64) WHERE version=1"); err != nil {
		t.Fatal(err)
	}
	if err := writer.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal("stable pre-change snapshot rejected", err)
	}
	if err := review(); !errors.Is(err, ErrConflict) {
		t.Fatal("new snapshot missed migration drift", err)
	}
}
