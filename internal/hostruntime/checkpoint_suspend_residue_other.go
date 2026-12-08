//go:build !linux

package hostruntime

import "context"

// observeSuspendResidueDurable needs the Linux store and jail layout.
func observeSuspendResidueDurable(context.Context, Profile, SuspendCommand, int) (suspendResidueFacts, error) {
	return suspendResidueFacts{}, ErrRecoveryRequired
}

func observeSuspendResidueDurableIn(context.Context, *checkpointJournal, Profile, SuspendCommand, int) (suspendResidueFacts, error) {
	return suspendResidueFacts{}, ErrRecoveryRequired
}
