//go:build !linux

package hostruntime

import "context"

type checkpointResumeRetirementSession struct{}

func (f *PersistentFleet) PrepareCheckpointResumeRetirement(context.Context, CheckpointResumeRetirementPreparationRequest) (CheckpointResumeRetirementPreparation, error) {
	return CheckpointResumeRetirementPreparation{}, ErrRecoveryRequired
}
func (f *PersistentFleet) RetireCheckpointResume(context.Context, CheckpointResumeRetirementExecution) (CheckpointResumeRetirementResult, error) {
	return CheckpointResumeRetirementResult{}, ErrRecoveryRequired
}
func (f *PersistentFleet) LookupCheckpointResumeRetirement(context.Context, CheckpointResumeRetirementCommand) (CheckpointResumeRetirementResult, bool, error) {
	return CheckpointResumeRetirementResult{}, false, ErrRecoveryRequired
}

func (f *PersistentFleet) PrepareCheckpointResumeRetirementWithProvenance(context.Context, CheckpointResumeRetirementPreparationRequest, string, PolicyObserver) (CheckpointResumeRetirementPreparation, error) {
	return CheckpointResumeRetirementPreparation{}, ErrRecoveryRequired
}
