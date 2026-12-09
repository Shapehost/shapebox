//go:build !linux

package hostruntime

import (
	"context"
	"errors"

	"github.com/shapehost/shapebox/internal/hoststack"
)

func ObserveHostStack(context.Context, Profile) (hoststack.Stack, error) {
	return hoststack.Stack{}, errors.New("Linux required")
}
