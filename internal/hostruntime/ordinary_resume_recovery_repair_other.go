//go:build !linux

package hostruntime

import "context"

func (f *PersistentFleet) PrepareOrdinaryResumeRecoveryRepair(context.Context, OrdinaryResumeRecoveryRepairPreparationRequest, string) (OrdinaryResumeRecoveryRepairPreparation, error) {
	return OrdinaryResumeRecoveryRepairPreparation{}, ErrRecoveryRequired
}
func (f *PersistentFleet) ExecuteOrdinaryResumeRecoveryRepair(context.Context, OrdinaryResumeRecoveryRepairExecution) (OrdinaryResumeRecoveryRepairResult, error) {
	return OrdinaryResumeRecoveryRepairResult{}, ErrRecoveryRequired
}
func (f *PersistentFleet) LookupOrdinaryResumeRecoveryRepair(context.Context, OrdinaryResumeRecoveryRepairCommand) (OrdinaryResumeRecoveryRepairResult, bool, error) {
	return OrdinaryResumeRecoveryRepairResult{}, false, ErrRecoveryRequired
}
