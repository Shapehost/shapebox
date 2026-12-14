package machines

import (
	"context"
	"database/sql"
	"time"

	"github.com/shapehost/shapebox/internal/cprecovery"
)

// The caller checks the restore receipt and authenticates the source
// separately from the independently witnessed inventory. For takeover
// use the original key, for fenced restore only a retained source key.
// A compromised or unavailable source must have no trusted key binding.
type upgradeRestoreSource struct {
	BackupManifestSHA256, Schema, TrustedKeyID string
}

type upgradeRestoreInstallation struct {
	NodeID  string
	Pin     upgradeAppendHead
	Journal upgradeRestoreJournal
}

type upgradeRestoreInventory struct {
	Source        upgradeRestoreSource
	Installations []upgradeRestoreInstallation
}

// Compare exactly the registered issuer histories, including unused zero
// heads and prior installations of the same node. A nil list is unknown.
// This private comparison supports one independently trusted source key.
// A mixed-key history needs separate rotation evidence and fails closed.
func reconcileUpgradeInventory(ctx context.Context, db *sql.DB, trusted upgradeRestoreSource, inventory upgradeRestoreInventory) (upgradeRestoreCounts, error) {
	return inventory.reconcile(ctx, db, trusted, nil)
}

type upgradeRestoreScope struct {
	upgradeRestoreSource
	receipt *cprecovery.Receipt
}

func (inventory upgradeRestoreInventory) reconcile(ctx context.Context, db *sql.DB, trusted upgradeRestoreSource, receipt *cprecovery.Receipt) (upgradeRestoreCounts, error) {
	if !commandHash.MatchString(trusted.BackupManifestSHA256) || !commandHash.MatchString(trusted.TrustedKeyID) ||
		trusted.Schema == "" || len(trusted.Schema) > 63 || trusted != inventory.Source {
		return upgradeRestoreCounts{}, ErrConflict
	}
	return compareUpgradeRestore(ctx, db, &upgradeRestoreScope{trusted, receipt}, inventory.Installations)
}

func upgradeRestoreDeadline(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
		return context.DeadlineExceeded
	}
	return nil
}

type upgradeRestoreIdentity struct{ node, install string }

// A nil source is reserved for the single-installation diagnostic. Keep
// every query, including the set comparison, in one read-only snapshot.
func compareUpgradeRestore(ctx context.Context, db *sql.DB, source *upgradeRestoreScope, installations []upgradeRestoreInstallation) (upgradeRestoreCounts, error) {
	var zero upgradeRestoreCounts
	if ctx == nil || db == nil {
		return zero, ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := upgradeRestoreDeadline(ctx); err != nil {
		return zero, err
	}
	if installations == nil || len(installations) > 1024 || source == nil && len(installations) != 1 {
		return zero, ErrConflict
	}
	type review struct {
		pin  upgradeAppendHead
		used map[string]upgradeRestoreAttempt
	}
	reviews := make(map[upgradeRestoreIdentity]review, len(installations))
	for _, item := range installations {
		if err := upgradeRestoreDeadline(ctx); err != nil {
			return zero, err
		}
		id := upgradeRestoreIdentity{item.NodeID, item.Pin.InstallSHA256}
		if _, exists := reviews[id]; exists || source != nil && item.Pin.KeyID != source.TrustedKeyID {
			return zero, ErrConflict
		}
		used, err := item.Journal.consumed(item.NodeID, item.Pin)
		if err != nil {
			return zero, err
		}
		reviews[id] = review{item.Pin, used}
	}
	if err := upgradeRestoreDeadline(ctx); err != nil {
		return zero, err
	}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return zero, err
	}
	defer tx.Rollback()
	if source != nil {
		// Fail rather than count a row-filtered subset as the complete set.
		if _, err := tx.ExecContext(ctx, "SET LOCAL row_security=off"); err != nil {
			return zero, err
		}
		// Read the restored migration ledger under the same schema,
		// visibility rules and MVCC snapshot as all issuer histories.
		if source.receipt != nil && source.receipt.CheckDatabaseTx(ctx, tx) != nil {
			return zero, ErrConflict
		}
		if err := checkUpgradeIntegrity(ctx, tx); err != nil {
			return zero, err
		}
		// readUpgradeHistory requires every reviewed key to exist. With
		// distinct review keys, cardinality equality proves exact coverage.
		// Check orphaned child rows too, even for an empty inventory.
		var covered bool
		err = tx.QueryRowContext(ctx, `SELECT pg_catalog.current_schema()::text=$1
 AND (SELECT count(*) FROM (SELECT 1 FROM node_upgrade_heads LIMIT 1025) h)=$2
 AND NOT EXISTS (SELECT 1 FROM node_service_upgrades u LEFT JOIN node_upgrade_heads h
 USING(node_id,install_receipt_sha256) WHERE h.node_id IS NULL)
 AND NOT EXISTS (SELECT 1 FROM node_upgrade_outcomes o LEFT JOIN node_service_upgrades u
 USING(node_id,install_receipt_sha256,sequence) WHERE u.node_id IS NULL)`, source.Schema, len(reviews)).Scan(&covered)
		if err != nil {
			return zero, err
		}
		if !covered {
			return zero, ErrConflict
		}
	}
	var total upgradeRestoreCounts
	for id, r := range reviews {
		if err := upgradeRestoreDeadline(ctx); err != nil {
			return zero, err
		}
		c, err := reconcileUpgradeRestoreTx(ctx, tx, id.node, r.pin, r.used)
		if err != nil {
			return zero, err
		}
		total.Reported += c.Reported
		total.Unreported += c.Unreported
		total.UnreportedVoided += c.UnreportedVoided
		total.UnreportedExpired += c.UnreportedExpired
		total.ConsumedUnreported += c.ConsumedUnreported
	}
	if err := upgradeRestoreDeadline(ctx); err != nil {
		return zero, err
	}
	if err := tx.Commit(); err != nil {
		return zero, err
	}
	if err := upgradeRestoreDeadline(ctx); err != nil {
		return zero, err
	}
	return total, nil
}
