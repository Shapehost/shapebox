//go:build !linux

package hostruntime

import "context"

type checkpointTransitionAmbiguousSession struct{}

func (f *PersistentFleet) PrepareTransitionAmbiguous(context.Context, TransitionAmbiguousPreparationRequest, string) (TransitionAmbiguousPreparation, error) {
	return TransitionAmbiguousPreparation{}, ErrRecoveryRequired
}
func (f *PersistentFleet) ExecuteTransitionAmbiguous(context.Context, TransitionAmbiguousExecution) (TransitionAmbiguousResult, error) {
	return TransitionAmbiguousResult{}, ErrRecoveryRequired
}
