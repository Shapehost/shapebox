//go:build !linux

package hostruntime

import (
	"context"

	"github.com/ccycv/agents-cloud/internal/checkpoint"
)

// observeDamageSourcePair needs the Linux retained-disk layout.
func observeDamageSourcePair(context.Context, Profile, checkpoint.Manifest) (checkpoint.SourceDiskObservation, checkpoint.SourceDiskObservation, error) {
	return checkpoint.SourceDiskObservation{}, checkpoint.SourceDiskObservation{}, ErrRecoveryRequired
}
