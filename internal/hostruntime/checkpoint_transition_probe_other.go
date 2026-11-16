//go:build !linux

package hostruntime

import (
	"context"
	"github.com/ccycv/agents-cloud/internal/checkpoint"
)

func checkpointTransitionProbeResources(checkpoint.Manifest) persistentRecoveryProof {
	return func(context.Context, Profile, PersistentOwnership, LaunchedOwnership) error {
		return ErrRecoveryRequired
	}
}
