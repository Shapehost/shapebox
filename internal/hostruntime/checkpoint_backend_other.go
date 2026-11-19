//go:build !linux

package hostruntime

import (
	"context"
	"github.com/ccycv/agents-cloud/internal/checkpoint"
)

func CurrentCheckpointCompatibility(context.Context, Profile) (checkpoint.Compatibility, error) {
	return checkpoint.Compatibility{}, ErrRecoveryRequired
}
func startCheckpointPersistentSession(context.Context, Profile, string, string, checkpoint.Manifest, string, func(context.Context, Profile) (checkpoint.Compatibility, error)) (persistentBackend, error) {
	return nil, ErrRecoveryRequired
}
