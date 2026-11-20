//go:build !linux

package hostruntime

import "context"

func checkpointVerifyCleanupPlans(context.Context, string, checkpointProjection) error {
	return ErrRecoveryRequired
}

func transitionCleanupPlansExpected(context.Context, string, checkpointProjection) error {
	return ErrRecoveryRequired
}
