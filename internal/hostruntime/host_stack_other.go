//go:build !linux

package hostruntime

import (
	"context"
	"errors"

	"github.com/ccycv/agents-cloud/internal/hoststack"
)

func ObserveHostStack(context.Context, Profile) (hoststack.Stack, error) {
	return hoststack.Stack{}, errors.New("Linux required")
}
