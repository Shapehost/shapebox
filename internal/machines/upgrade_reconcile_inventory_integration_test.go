//go:build integration

package machines

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
)

func TestUpgradeReconcileInventory(t *testing.T) {
	db, ctx, actor, initial, signer, p := upgradeInstallationFixture(t, false)
	source := upgradeRestoreSource{BackupManifestSHA256: upgradeHistoryHash([]byte("backup")), TrustedKeyID: initial.KeyID}
	if err := db.QueryRowContext(ctx, "SELECT current_schema()").Scan(&source.Schema); err != nil {
		t.Fatal(err)
	}
	inv := upgradeRestoreInventory{Source: source, Installations: []upgradeRestoreInstallation{}}
	check := func(want upgradeRestoreCounts) {
		t.Helper()
		got, err := reconcileUpgradeInventory(ctx, db, source, inv)
		if got != want || err != nil {
			t.Fatalf("got %+v, %v, want %+v", got, err, want)
		}
	}
	refuse := func(s upgradeRestoreSource, v upgradeRestoreInventory) {
		t.Helper()
		got, err := reconcileUpgradeInventory(ctx, db, s, v)
		if !errors.Is(err, ErrConflict) || got != (upgradeRestoreCounts{}) {
			t.Fatal("unsafe inventory result", got, err)
		}
	}
	check(upgradeRestoreCounts{})
	refuse(source, upgradeRestoreInventory{Source: source})
	// Two installations share a node ID. The third is a retained empty
	// head, which the inventory must account for even without an issuance.
	for i := 1; i <= 3; i++ {
		pin := initial
		pin.InstallSHA256 = upgradeHistoryHash([]byte(fmt.Sprintf("install-%d", i)))
		pin.HeadSHA256 = upgradeHistoryHash([]byte("linux_node_service_upgrade_issuer/v1\x00" + p.NodeID + pin.InstallSHA256))
		if _, err := db.ExecContext(ctx, `INSERT INTO node_upgrade_heads(node_id,install_receipt_sha256,key_id,head_sha256)
 VALUES($1,decode($2,'hex'),decode($3,'hex'),decode($4,'hex'))`, p.NodeID, pin.InstallSHA256, pin.KeyID, pin.HeadSHA256); err != nil {
			t.Fatal(err)
		}
		refuse(source, inv)
		if i < 3 {
			p.ID = fmt.Sprintf("%032x", i)
			key := fmt.Sprintf("inventory-%d", i)
			signed, err := signer.SignUpgrade(p)
			if err != nil {
				t.Fatal(err)
			}
			digest, err := upgradeEnvelopeRequestDigest(p, pin.InstallSHA256)
			if err != nil {
				t.Fatal(err)
			}
			lock, err := lockUpgradeMaintenance(ctx, upgradeMaintenanceTx(t, db, ctx), actor, p.NodeID)
			if err != nil {
				t.Fatal(err)
			}
			if err := lock.lockTargetPolicy(ctx, p.PolicyID, p.Artifacts); err != nil {
				t.Fatal(err)
			}
			wire, err := lock.appendUpgrade(ctx, pin, key, digest, signed, signed.Payload.ExpiresAt)
			if err != nil {
				t.Fatal(err)
			}
			entry, err := json.Marshal(upgradeHistoryEntry{1, pin.HeadSHA256, actor, upgradeHistoryHash([]byte(key)), wire})
			if err != nil {
				t.Fatal(err)
			}
			pin.Sequence = 1
			pin.CanonicalBytes = len(entry)
			pin.HeadSHA256 = upgradeHistoryHash(entry)
		}
		j := upgradeRestoreJournal{p.NodeID, pin.InstallSHA256, pin.InstallSHA256, true, []upgradeRestoreAttempt{}}
		inv.Installations = append(inv.Installations, upgradeRestoreInstallation{p.NodeID, pin, j})
	}
	before := auditCount(t, ctx, db)
	check(upgradeRestoreCounts{Unreported: 2})
	a, b, c := inv.Installations[0], inv.Installations[1], inv.Installations[2]
	inv.Installations = []upgradeRestoreInstallation{c, b, a}
	check(upgradeRestoreCounts{Unreported: 2})
	unknown := upgradeRestoreInstallation{p.NodeID, initial, upgradeRestoreJournal{p.NodeID, initial.InstallSHA256, initial.InstallSHA256, true, []upgradeRestoreAttempt{}}}
	pending := b
	pending.Journal.PendingResolved = false
	for _, list := range [][]upgradeRestoreInstallation{{a, b}, {a, b, c, unknown}, {a, b, unknown}, {a, b, b}, {a, c, pending}} {
		refuse(source, upgradeRestoreInventory{source, list})
	}
	bad := source
	bad.BackupManifestSHA256 = upgradeHistoryHash(nil)
	refuse(bad, inv)
	bad = source
	bad.TrustedKeyID = ""
	refuse(bad, upgradeRestoreInventory{bad, inv.Installations})
	bad.TrustedKeyID = upgradeHistoryHash(nil)
	refuse(bad, upgradeRestoreInventory{bad, inv.Installations})
	bad = source
	bad.Schema = "different_schema"
	refuse(bad, upgradeRestoreInventory{bad, inv.Installations})
	late := delayedReleaseContext{ctx}
	if got, err := reconcileUpgradeInventory(late, db, source, inv); !errors.Is(err, context.DeadlineExceeded) || got != (upgradeRestoreCounts{}) {
		t.Fatal("late inventory", got, err)
	}
	if got, err := reconcileUpgradeRestore(late, db, a.NodeID, a.Pin, a.Journal); !errors.Is(err, context.DeadlineExceeded) || got != (upgradeRestoreCounts{}) {
		t.Fatal("late installation", got, err)
	}
	unchanged(t, ctx, db, before, "read-only inventory")
}
