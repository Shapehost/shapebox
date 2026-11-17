//go:build !linux

package hostruntime

import "context"

type ordinaryResumeCleanupSession struct{}

func (f *PersistentFleet) PrepareOrdinaryResumeCleanup(context.Context, OrdinaryResumeCleanupPreparationRequest) (OrdinaryResumeCleanupPreparation, error) {
	return OrdinaryResumeCleanupPreparation{}, ErrRecoveryRequired
}
func (f *PersistentFleet) ExecuteOrdinaryResumeCleanup(context.Context, OrdinaryResumeCleanupExecution) (OrdinaryResumeCleanupResult, error) {
	return OrdinaryResumeCleanupResult{}, ErrRecoveryRequired
}
func (f *PersistentFleet) LookupOrdinaryResumeCleanup(context.Context, OrdinaryResumeCleanupCommand) (OrdinaryResumeCleanupResult, bool, error) {
	return OrdinaryResumeCleanupResult{}, false, ErrRecoveryRequired
}

func (f *PersistentFleet) InspectOrdinaryResumeCleanup(context.Context, OrdinaryResumeCleanupCommand) (OrdinaryResumeCleanupProgress, error) {
	return OrdinaryResumeCleanupProgress{}, ErrRecoveryRequired
}

func ordinaryCleanupCompleted(context.Context, Profile, checkpointProjection) (OrdinaryResumeCleanupResult, bool, error) {
	return OrdinaryResumeCleanupResult{}, false, nil
}

func VerifyOrdinaryCleanedCheckpointHistory(context.Context, string) (CheckpointDrainHistory, error) {
	return CheckpointDrainHistory{}, ErrRecoveryRequired
}
