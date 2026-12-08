//go:build !linux

package hostruntime

import (
	"context"
	"github.com/shapehost/shapebox/internal/checkpoint"
)

func pinCheckpointRecoveryBacking(context.Context, Profile, PersistentOwnership, checkpoint.Manifest) (func(), error) {
	return nil, ErrRecoveryRequired
}
