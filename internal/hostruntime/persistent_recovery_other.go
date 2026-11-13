//go:build !linux

package hostruntime

import "context"

func validatePersistentRecoveryResources(context.Context, Profile, PersistentOwnership, LaunchedOwnership) error {
	return ErrRecoveryRequired
}
func recoverPersistentResources(context.Context, Profile, PersistentOwnership, LaunchedOwnership) error {
	return ErrRecoveryRequired
}
