//go:build !linux

package hostruntime

import "context"

type checkpointTransitionPredecessorDisposalSession struct{}

func (f *PersistentFleet) PrepareTransitionPredecessorDisposal(context.Context, TransitionPredecessorDisposalPreparationRequest) (TransitionPredecessorDisposalPreparation, error) {
	return TransitionPredecessorDisposalPreparation{}, ErrRecoveryRequired
}
func (f *PersistentFleet) DisposeTransitionPredecessorCopy(context.Context, TransitionPredecessorDisposalExecution) (TransitionPredecessorDisposalResult, error) {
	return TransitionPredecessorDisposalResult{}, ErrRecoveryRequired
}
func (f *PersistentFleet) LookupTransitionPredecessorDisposal(context.Context, TransitionPredecessorDisposalCommand) (TransitionPredecessorDisposalResult, bool, error) {
	return TransitionPredecessorDisposalResult{}, false, ErrRecoveryRequired
}
