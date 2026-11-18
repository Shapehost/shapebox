//go:build !linux

package hostruntime

import "context"

func retireRegisteredRoot(context.Context, RebootRecoveryPolicy, RebootRetirementExecution, func(context.Context) (GenerationObservation, error)) (RebootRetirementResult, error) {
	return RebootRetirementResult{}, ErrRecoveryRequired
}

func RecoveryRegistryIdentity(string) (ObjectIdentity, error) {
	return ObjectIdentity{}, ErrRecoveryRequired
}

func recoveryRegistryHasFence(string, ObjectIdentity, string) (bool, error) {
	return false, ErrRecoveryRequired
}

func retireRegisteredRootWithPreparation(context.Context, RebootRecoveryPolicy, RebootRetirementExecution, func(context.Context) (GenerationObservation, error), func(string, string), *rebootPreparationHandoff) (RebootRetirementResult, error) {
	return RebootRetirementResult{}, ErrRecoveryRequired
}

func collectRegisteredRoot(context.Context, RebootRecoveryPolicy, RebootCollectionExecution, func(context.Context) (GenerationObservation, error), string, func(string)) (RebootCollectionResult, error) {
	return RebootCollectionResult{}, ErrRecoveryRequired
}
