//go:build !linux

package hostruntime

import (
	"context"
	"github.com/shapehost/shapebox/internal/checkpoint"
)

func CurrentCheckpointCompatibility(context.Context, Profile) (checkpoint.Compatibility, error) {
	return checkpoint.Compatibility{}, ErrRecoveryRequired
}
func startCheckpointPersistentSession(context.Context, Profile, string, string, checkpoint.Manifest, string, func(context.Context, Profile) (checkpoint.Compatibility, error)) (persistentBackend, error) {
	return nil, ErrRecoveryRequired
}
