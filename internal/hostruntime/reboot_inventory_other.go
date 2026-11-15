//go:build !linux

package hostruntime

import "context"

func inspectRecoveryInventory(context.Context, RecoveryInventoryRequest) (RecoveryGraph, error) {
	return RecoveryGraph{}, ErrRecoveryRequired
}
