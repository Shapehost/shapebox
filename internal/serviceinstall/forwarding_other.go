//go:build !linux

package serviceinstall

import (
	"context"
	"errors"
)

func newForwardingIO() (forwardingIO, error) { return nil, errors.New("Linux required") }

func forwardingRuntimeDrained(context.Context) error { return errors.New("Linux required") }

func forwardingWorkspaceDrained(context.Context) error { return errors.New("Linux required") }

func forwardingWorkspaceDrainedExcept(context.Context, []string) error {
	return errors.New("Linux required")
}

func forwardingWorkspaceDrainedExceptHeld(context.Context, []string, string) error {
	return errors.New("Linux required")
}
