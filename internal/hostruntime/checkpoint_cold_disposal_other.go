//go:build !linux

package hostruntime

import "context"

func removeColdDisposalFiles(context.Context, Profile, CheckpointColdRecoveryCommand) error {
	return ErrInvalid
}
func inspectColdTargetFiles(Profile, CheckpointColdRecoveryCommand, bool) error { return ErrInvalid }
