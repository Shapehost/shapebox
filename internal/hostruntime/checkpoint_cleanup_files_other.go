//go:build !linux

package hostruntime

import (
	"context"
	"github.com/shapehost/shapebox/internal/checkpoint"
)

func checkpointRemoveCapture(context.Context, Profile, checkpoint.Manifest) error {
	return ErrRecoveryRequired
}
func checkpointRemoveBacking(context.Context, Profile, string, checkpoint.Manifest) error {
	return ErrRecoveryRequired
}
func checkpointRemoveRuntime(Profile, string) error { return ErrRecoveryRequired }
