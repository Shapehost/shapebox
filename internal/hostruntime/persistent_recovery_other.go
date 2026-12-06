//go:build !linux

package hostruntime

import "context"

func validatePersistentRecoveryResources(context.Context, Profile, PersistentOwnership, LaunchedOwnership) error {
	return ErrRecoveryRequired
}
func recoverPersistentResources(context.Context, Profile, PersistentOwnership, LaunchedOwnership) error {
	return ErrRecoveryRequired
}
func interruptedStartAbsent(context.Context, Profile, string) error { return ErrRecoveryRequired }
func validateInterruptedStartResources(context.Context, Profile, PersistentOwnership, *LaunchedOwnership) error {
	return ErrRecoveryRequired
}
func recoverInterruptedStartResources(context.Context, Profile, PersistentOwnership, *LaunchedOwnership) error {
	return ErrRecoveryRequired
}
func interruptedUnpinnedResources(context.Context, Profile, string, unpinnedAttribution, bool) error {
	return ErrRecoveryRequired
}
func DraftUnpinnedCreateEvidence(context.Context, string, string) (UnpinnedCreateEvidence, error) {
	return UnpinnedCreateEvidence{}, ErrRecoveryRequired
}
