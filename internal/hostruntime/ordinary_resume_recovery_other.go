//go:build !linux

package hostruntime

import "context"

type ordinaryResumeRecoverySession struct{}

func (f *PersistentFleet) PrepareOrdinaryResumeRecovery(context.Context, OrdinaryResumeRecoveryPreparationRequest, string) (OrdinaryResumeRecoveryPreparation, error) {
	return OrdinaryResumeRecoveryPreparation{}, ErrRecoveryRequired
}
func (f *PersistentFleet) ExecuteOrdinaryResumeRecovery(context.Context, OrdinaryResumeRecoveryExecution) (OrdinaryResumeRecoveryResult, error) {
	return OrdinaryResumeRecoveryResult{}, ErrRecoveryRequired
}
func (f *PersistentFleet) LookupOrdinaryResumeRecovery(context.Context, OrdinaryResumeRecoveryCommand) (OrdinaryResumeRecoveryResult, bool, error) {
	return OrdinaryResumeRecoveryResult{}, false, ErrRecoveryRequired
}
