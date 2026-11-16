//go:build !linux

package hostruntime

import "context"

type checkpointTransitionResumeSession struct{}

func (f *PersistentFleet) PrepareTransitionResume(context.Context, TransitionResumePreparationRequest, string, PolicyObserver) (TransitionResumePreparation, error) {
	return TransitionResumePreparation{}, ErrRecoveryRequired
}
func (f *PersistentFleet) ExecuteTransitionResume(context.Context, TransitionExecutionAuthorization) (TransitionResumeResult, error) {
	return TransitionResumeResult{}, ErrRecoveryRequired
}
