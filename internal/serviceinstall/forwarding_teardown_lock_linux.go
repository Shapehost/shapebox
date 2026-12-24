package serviceinstall

import (
	"context"
	"errors"
	"os"
)

// RecoverTeardownForwarding performs the same recovery as RecoverIPv4Forwarding
// while teardown holds the installed configuration directory exclusively.
// The caller retains the original descriptor and lock through receipt publication.
func RecoverTeardownForwarding(ctx context.Context, config *os.File) error {
	if os.Geteuid() != 0 {
		return errors.New("root required")
	}
	if upgradeReviewExpired(ctx) || !rollbackRootMatches(config, configRoot) {
		return ErrRecoveryRequired
	}
	stamp, err := lockedUpgradeDataStamp(config)
	if err != nil {
		return ErrRecoveryRequired
	}
	intact := func() bool {
		if !rollbackRootMatches(config, configRoot) {
			return false
		}
		current, err := lockedUpgradeDataStamp(config)
		return err == nil && current == stamp && !upgradeReviewExpired(ctx)
	}
	if err := networkTransactionLocked(ctx, networkConfigPath, true, intact); err != nil {
		return err
	}
	if !intact() {
		return ErrRecoveryRequired
	}
	return nil
}
