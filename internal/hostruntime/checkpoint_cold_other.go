//go:build !linux

package hostruntime

import "context"

type checkpointColdDisks struct {
	Root retainedDiskSeal `json:"root"`
	Data retainedDiskSeal `json:"data"`
}

func prepareCheckpointColdDisks(context.Context, Profile, CheckpointColdRecoveryCommand, string) (checkpointColdDisks, error) {
	return checkpointColdDisks{}, ErrInvalid
}
func verifyCheckpointColdDisks(context.Context, Profile, CheckpointColdRecoveryCommand, checkpointColdDisks) error {
	return ErrInvalid
}
