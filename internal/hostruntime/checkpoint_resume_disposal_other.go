//go:build !linux

package hostruntime

import "context"

type checkpointResumeDisposalSession struct{}

func (f *PersistentFleet) PrepareCheckpointResumeDisposal(context.Context, CheckpointResumeDisposalPreparationRequest) (CheckpointResumeDisposalPreparation, error) {
	return CheckpointResumeDisposalPreparation{}, ErrRecoveryRequired
}
func (f *PersistentFleet) DisposeCheckpointResume(context.Context, CheckpointResumeDisposalExecution) (CheckpointResumeDisposalResult, error) {
	return CheckpointResumeDisposalResult{}, ErrRecoveryRequired
}
func (f *PersistentFleet) LookupCheckpointResumeDisposal(context.Context, CheckpointResumeDisposalCommand) (CheckpointResumeDisposalResult, bool, error) {
	return CheckpointResumeDisposalResult{}, false, ErrRecoveryRequired
}
