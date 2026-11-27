//go:build !linux

package hostruntime

import "context"

func inspectRecoveryInventory(context.Context, RecoveryInventoryRequest) (RecoveryGraph, error) {
	return RecoveryGraph{}, ErrRecoveryRequired
}

// RecoveryInventoryPathVerdict refuses on unsupported platforms.
func RecoveryInventoryPathVerdict(string) error { return ErrRecoveryRequired }
