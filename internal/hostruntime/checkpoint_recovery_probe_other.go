//go:build !linux

package hostruntime

import (
	"context"
	"github.com/ccycv/agents-cloud/internal/checkpoint"
)

func checkpointProbeResources(checkpoint.Manifest) persistentRecoveryProof {
	return func(context.Context, Profile, PersistentOwnership, LaunchedOwnership) error { return ErrInvalid }
}
