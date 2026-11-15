//go:build !linux

package hostruntime

import "context"

func retireRegisteredRoot(context.Context, RebootRecoveryPolicy, RebootRetirementExecution, func(context.Context) (GenerationObservation, error)) (RebootRetirementResult, error) {
	return RebootRetirementResult{}, ErrRecoveryRequired
}
