//go:build !linux

package hostruntime

import "context"

type ordinaryResumeDisposalSession struct{}

func (f *PersistentFleet) PrepareOrdinaryResumeDisposal(context.Context, OrdinaryResumeDisposalPreparationRequest) (OrdinaryResumeDisposalPreparation, error) {
	return OrdinaryResumeDisposalPreparation{}, ErrRecoveryRequired
}
func (f *PersistentFleet) ExecuteOrdinaryResumeDisposal(context.Context, OrdinaryResumeDisposalExecution) (OrdinaryResumeDisposalResult, error) {
	return OrdinaryResumeDisposalResult{}, ErrRecoveryRequired
}
func (f *PersistentFleet) LookupOrdinaryResumeDisposal(context.Context, OrdinaryResumeDisposalCommand) (OrdinaryResumeDisposalResult, bool, error) {
	return OrdinaryResumeDisposalResult{}, false, ErrRecoveryRequired
}

func (f *PersistentFleet) InspectOrdinaryResumeDisposal(context.Context, OrdinaryResumeDisposalCommand) (OrdinaryResumeDisposalProgress, error) {
	return OrdinaryResumeDisposalProgress{}, ErrRecoveryRequired
}
