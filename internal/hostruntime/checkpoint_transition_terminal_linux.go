//go:build linux

package hostruntime

import (
	"context"
	"github.com/shapehost/shapebox/internal/checkpoint"
)

func checkpointTransitionTerminalResources(drain bool, manifest checkpoint.Manifest) persistentRecoveryProof {
	return func(ctx context.Context, p Profile, prepared PersistentOwnership, launched LaunchedOwnership) error {
		if err := transitionProbeProcessesAbsent(ctx, prepared.Helper, launched.Process); err != nil {
			return err
		}
		if err := checkpointRecoveryResources(drain, manifest)(ctx, p, prepared, launched); err != nil {
			return err
		}
		return transitionProbeProcessesAbsent(ctx, prepared.Helper, launched.Process)
	}
}
