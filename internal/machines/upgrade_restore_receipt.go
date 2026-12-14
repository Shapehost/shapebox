package machines

import (
	"context"
	"slices"
	"time"

	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/cprecovery"
	"github.com/shapehost/shapebox/internal/executiongrant"
)

// Use the restored installation's configuration, loaded CA set and store.
// Never select the source key from inventory rows. This private comparison
// cannot change signing authority, retired keys or the startup decision.
func (s *Store) upgradeRestoreReceipt(cfg config.Config, activeCA []byte, verifyOnly [][]byte) (cprecovery.Receipt, upgradeRestoreSource, error) {
	var zero cprecovery.Receipt
	var none upgradeRestoreSource
	if s == nil || s.signer.PublicKey() == "" || cfg.RecoveryReceiptFile == "" || cfg.Validate() != nil ||
		len(verifyOnly) != len(cfg.NodeCAVerifyCertFiles) {
		return zero, none, ErrConflict
	}
	r, err := cprecovery.LoadReceipt(cfg.RecoveryReceiptFile)
	if err != nil || r.CheckConfig(cfg) != nil || r.CheckKeySet(activeCA, verifyOnly, s.signer.PublicKey()) != nil {
		return zero, none, ErrConflict
	}
	configured, err := r.ExecutionRetiredKeys(cfg.ExecutionRetiredPublicKeys)
	if err != nil {
		return zero, none, ErrConflict
	}
	retired, err := retiredExecutionKeys(s.signer, configured)
	if err != nil || !slices.Equal(retired, s.retiredExecutionKeys) {
		return zero, none, ErrConflict
	}
	var key string
	switch r.Mode {
	case cprecovery.ModeTakeover:
		key = r.Keys.ExecutionSigningPublicKey
	case cprecovery.ModeFenced:
		// A legacy fenced receipt gives no independent source disposition.
		if r.SourceKeys == nil || r.SourceExecutionKey != cprecovery.SourceExecutionKeyRetained ||
			!slices.Contains(retired, r.SourceKeys.ExecutionSigningPublicKey) {
			return zero, none, ErrConflict
		}
		key = r.SourceKeys.ExecutionSigningPublicKey
	default:
		return zero, none, ErrConflict
	}
	id := executiongrant.KeyIDFor(key)
	if id == "" {
		return zero, none, ErrConflict
	}
	return r, upgradeRestoreSource{r.BackupManifestSHA256, r.Schema, id}, nil
}

// Check the restored migration prefix inside the inventory snapshot.
// The caller protects the receipt, installation and trusted database selection
// through the review and cancels ctx on any change.
func (s *Store) reconcileUpgradeReceipt(ctx context.Context, cfg config.Config, activeCA []byte, verifyOnly [][]byte, inventory upgradeRestoreInventory) (upgradeRestoreCounts, error) {
	var zero upgradeRestoreCounts
	if ctx == nil || s == nil || s.db == nil {
		return zero, ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := upgradeRestoreDeadline(ctx); err != nil {
		return zero, err
	}
	r, source, err := s.upgradeRestoreReceipt(cfg, activeCA, verifyOnly)
	if err != nil || source != inventory.Source {
		return zero, ErrConflict
	}
	if err := upgradeRestoreDeadline(ctx); err != nil {
		return zero, err
	}
	return inventory.reconcile(ctx, s.db, source, &r)
}
