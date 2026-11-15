//go:build !linux

package hostruntime

import "context"

func verifyContainedHelperDead(PersistentOwnership) error { return ErrRecoveryRequired }
func validateContainedResources(context.Context, Profile, PersistentOwnership, PersistentContainment) error {
	return ErrRecoveryRequired
}
func terminateContainedResources(context.Context, Profile, PersistentOwnership, PersistentContainment, string) (coldContainedDrainProof, error) {
	return coldContainedDrainProof{}, ErrRecoveryRequired
}
func inspectColdContainedFiles(Profile, CheckpointColdContainedRecoveryCommand, PersistentOwnership) error {
	return ErrRecoveryRequired
}
func removeColdContainedFiles(context.Context, Profile, CheckpointColdContainedRecoveryCommand, PersistentOwnership) error {
	return ErrRecoveryRequired
}
func verifyColdContainedRemovalMetadata(string, CheckpointColdContainedRecoveryCommand, PersistentOwnership) error {
	return ErrRecoveryRequired
}
