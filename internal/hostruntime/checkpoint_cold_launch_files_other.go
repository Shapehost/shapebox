//go:build !linux

package hostruntime

import "context"

func removeColdLaunchFiles(context.Context, Profile, CheckpointColdLaunchRecoveryCommand, PersistentOwnership) error {
	return ErrRecoveryRequired
}
func verifyColdLaunchDead(PersistentOwnership, LaunchedOwnership) error { return ErrRecoveryRequired }
func verifyColdLaunchRemovalMetadata(string, CheckpointColdLaunchRecoveryCommand, PersistentOwnership) error {
	return ErrRecoveryRequired
}
func inspectColdLaunchFiles(Profile, CheckpointColdLaunchRecoveryCommand, PersistentOwnership) error {
	return ErrRecoveryRequired
}
