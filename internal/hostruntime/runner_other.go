//go:build !linux

package hostruntime

import (
	"context"
	"errors"
)

type LinuxRunner struct{}

func (LinuxRunner) Run(context.Context, Profile, string) (Evidence, error) {
	return Evidence{}, errors.New("Linux required")
}
