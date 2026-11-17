//go:build !linux

package hostruntime

import "context"

type checkpointTransitionAmbiguousDisposalSession struct{}

func (f *PersistentFleet) PrepareTransitionAmbiguousDisposal(context.Context, TransitionAmbiguousDisposalPreparationRequest, string) (TransitionAmbiguousDisposalPreparation, error) {
	return TransitionAmbiguousDisposalPreparation{}, ErrRecoveryRequired
}
func (f *PersistentFleet) DisposeTransitionAmbiguousCopy(context.Context, TransitionAmbiguousDisposalExecution) (TransitionAmbiguousDisposalResult, error) {
	return TransitionAmbiguousDisposalResult{}, ErrRecoveryRequired
}
func (f *PersistentFleet) LookupTransitionAmbiguousDisposal(context.Context, TransitionAmbiguousDisposalCommand) (TransitionAmbiguousDisposalResult, bool, error) {
	return TransitionAmbiguousDisposalResult{}, false, ErrRecoveryRequired
}
