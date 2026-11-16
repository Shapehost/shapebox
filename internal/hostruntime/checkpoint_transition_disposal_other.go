//go:build !linux

package hostruntime

import "context"

type checkpointTransitionDisposalSession struct{}

func (f *PersistentFleet) PrepareTransitionDisposal(context.Context, TransitionDisposalPreparationRequest) (TransitionDisposalPreparation, error) {
	return TransitionDisposalPreparation{}, ErrRecoveryRequired
}
func (f *PersistentFleet) DisposeTransitionCopy(context.Context, TransitionDisposalExecution) (TransitionDisposalResult, error) {
	return TransitionDisposalResult{}, ErrRecoveryRequired
}
func (f *PersistentFleet) LookupTransitionDisposal(context.Context, TransitionDisposalCommand) (TransitionDisposalResult, bool, error) {
	return TransitionDisposalResult{}, false, ErrRecoveryRequired
}
