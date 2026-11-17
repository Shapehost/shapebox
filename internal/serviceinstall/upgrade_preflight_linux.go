//go:build linux

package serviceinstall

import (
	"context"
	"errors"
	"fmt"
	"os"
)

// runtimeUpgradePreflight is node-local and read-only. A missing workspace
// holds nothing; any other state must pass the conservative drain verifier,
// and checkpoint-history failures are reported as a checkpoint dependency.
func runtimeUpgradePreflight(ctx context.Context, workspace string) error {
	if _, e := os.Lstat(workspace); os.IsNotExist(e) {
		return nil
	} else if e != nil {
		return e
	}
	if e := drainedWorkspace(ctx, workspace); e != nil {
		if errors.Is(e, errCheckpointHistoryUnresolved) {
			return fmt.Errorf("%w: %w", ErrUpgradeCheckpointDependency, e)
		}
		return fmt.Errorf("%w: %w", ErrUpgradeRuntimeNotDrained, e)
	}
	return nil
}
