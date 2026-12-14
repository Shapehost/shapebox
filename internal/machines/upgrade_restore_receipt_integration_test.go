//go:build integration

package machines

import (
	"context"
	"errors"
	"testing"

	"github.com/shapehost/shapebox/internal/cprecovery"
)

func TestUpgradeReconcileReceipt(t *testing.T) {
	db, ctx, _, pin, original, p := upgradeInstallationFixture(t, true)
	var schema string
	if err := db.QueryRowContext(ctx, "SELECT current_schema()").Scan(&schema); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{cprecovery.ModeTakeover, cprecovery.ModeFenced} {
		t.Run(mode, func(t *testing.T) {
			active := original
			var retired []string
			if mode == cprecovery.ModeFenced {
				active = upgradeReceiptSigner(t)
				retired = []string{original.PublicKey()}
			}
			store, err := NewStoreWithExecutionKeys(db, active, retired)
			if err != nil {
				t.Fatal(err)
			}
			cfg, ca, r := upgradeRecoveryFixture(t, active)
			r.Schema = schema
			if mode == cprecovery.ModeFenced {
				r.Mode, r.Format, r.AttestationSHA256 = mode, "agents-cloud-control-plane-restore-receipt-v2", ""
				r.SourceKeys = &cprecovery.KeyIdentity{NodeCACertSHA256: upgradeHistoryHash([]byte("source CA")), ExecutionSigningPublicKey: original.PublicKey()}
				r.SourceExecutionKey = cprecovery.SourceExecutionKeyRetained
			}
			writeUpgradeReceipt(t, cfg, r)
			j := upgradeRestoreJournal{p.NodeID, pin.InstallSHA256, pin.InstallSHA256, true, []upgradeRestoreAttempt{}}
			inv := upgradeRestoreInventory{upgradeRestoreSource{r.BackupManifestSHA256, schema, pin.KeyID}, []upgradeRestoreInstallation{{p.NodeID, pin, j}}}
			before := auditCount(t, ctx, db)
			check := func(ctx context.Context, inventory upgradeRestoreInventory, want error) {
				t.Helper()
				got, err := store.reconcileUpgradeReceipt(ctx, cfg, ca, nil, inventory)
				if !errors.Is(err, want) || got != (upgradeRestoreCounts{}) {
					t.Fatalf("got %+v %v, want zero counts and %v", got, err, want)
				}
			}
			check(ctx, inv, nil)
			check(delayedReleaseContext{ctx}, inv, context.DeadlineExceeded)
			bad := inv
			bad.Source.BackupManifestSHA256 = upgradeHistoryHash(nil)
			check(ctx, bad, ErrConflict)
			bad = inv
			bad.Installations = []upgradeRestoreInstallation{}
			check(ctx, bad, ErrConflict)
			if mode == cprecovery.ModeFenced {
				bad = inv
				bad.Source.TrustedKeyID = active.KeyID()
				check(ctx, bad, ErrConflict)
			}
			r.Migrations.PlanSHA256 = upgradeHistoryHash(nil)
			writeUpgradeReceipt(t, cfg, r)
			check(ctx, inv, ErrConflict)
			unchanged(t, ctx, db, before, "protected restore receipt comparison")
		})
	}
}
