//go:build !linux

package serviceinstall

import (
	"context"
	"errors"
	"os"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

func networkTransactionWithLock(context.Context, string, bool, *os.File) error {
	return errors.New("Linux required")
}

func newForwardingIO() (forwardingIO, error) { return nil, errors.New("Linux required") }

func forwardingRuntimeDrained(context.Context) error { return errors.New("Linux required") }

func forwardingWorkspaceDrained(context.Context) error { return errors.New("Linux required") }

func forwardingRuntimeDrainedExceptHeld(context.Context, []string, string) error {
	return errors.New("Linux required")
}

func forwardingRuntimeResidue(context.Context) error { return errors.New("Linux required") }

func forwardingWorkspaceDrainedExcept(context.Context, []string) error {
	return errors.New("Linux required")
}

func forwardingWorkspaceDrainedExceptHeld(context.Context, []string, string) error {
	return errors.New("Linux required")
}

func forwardingPreparedExceptHeld(context.Context, string, string) (hostruntime.HeldPersistentNetwork, error) {
	return hostruntime.HeldPersistentNetwork{}, errors.New("Linux required")
}

func forwardingWorkspaceDrainedExceptStaged(context.Context, []string, string) error {
	return errors.New("Linux required")
}

func forwardingPreparedExceptStaged(context.Context, string, string) (hostruntime.StagedPersistentNetwork, error) {
	return hostruntime.StagedPersistentNetwork{}, errors.New("Linux required")
}

func releaseStagedNetwork(context.Context, string, hostruntime.StagedPersistentNetwork) error {
	return errors.New("Linux required")
}
