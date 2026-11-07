//go:build !linux

package hostruntime

import (
	"context"
	"errors"
)

func observeHostGeneration(context.Context, Profile) (HostGeneration, error) {
	return HostGeneration{}, errors.New("Linux required")
}
