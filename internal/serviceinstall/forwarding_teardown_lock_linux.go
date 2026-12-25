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
	return networkTransactionWithLock(ctx, networkConfigPath, true, config)
}

// A caller paused between open and flock could hold a directory that
// teardown has since archived. Check the original lock against the live
// path before selecting DATA and keep checking it through the transaction.
func networkTransactionWithLock(ctx context.Context, path string, recover bool, config *os.File) error {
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
	err = networkTransactionLocked(ctx, path, recover, intact)
	if !intact() {
		return ErrRecoveryRequired
	}
	return err
}
