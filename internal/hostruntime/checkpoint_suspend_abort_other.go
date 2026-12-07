//go:build !linux

package hostruntime

import (
	"context"

	"github.com/ccycv/agents-cloud/internal/checkpoint"
)

// removeSuspendResidue needs the Linux jail and capture layout.
func removeSuspendResidue(Profile, SuspendCommand, int, []SuspendResidueObject, bool, func(string) error) error {
	return ErrRecoveryRequired
}

// suspendPublicationTrace needs the Linux store reader.
func suspendPublicationTrace(context.Context, Profile, string) (checkpoint.PublicationTrace, error) {
	return checkpoint.PublicationTrace{}, ErrRecoveryRequired
}

// openSuspendSourceJail needs the Linux jail layout.
func openSuspendSourceJail(Profile, SuspendCommand) (int, func(), error) {
	return -1, func() {}, ErrRecoveryRequired
}
