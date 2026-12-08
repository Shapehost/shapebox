//go:build !linux

package hostruntime

import (
	"context"
	"github.com/shapehost/shapebox/internal/checkpoint"
)

func checkpointTransitionTerminalResources(bool, checkpoint.Manifest) persistentRecoveryProof {
	return func(context.Context, Profile, PersistentOwnership, LaunchedOwnership) error {
		return ErrRecoveryRequired
	}
}
