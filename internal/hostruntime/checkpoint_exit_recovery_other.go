//go:build !linux

package hostruntime

import (
	"context"
	"github.com/ccycv/agents-cloud/internal/checkpoint"
)

func pinCheckpointRecoveryBacking(context.Context, Profile, PersistentOwnership, checkpoint.Manifest) (func(), error) {
	return nil, ErrRecoveryRequired
}
