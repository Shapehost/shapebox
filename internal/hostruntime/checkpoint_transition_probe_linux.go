//go:build linux

package hostruntime

import (
	"context"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"os"
	"path/filepath"
)

func checkpointTransitionProbeResources(manifest checkpoint.Manifest) persistentRecoveryProof {
	return func(ctx context.Context, p Profile, prepared PersistentOwnership, launched LaunchedOwnership) error {
		// This observation requires retained cgroup identity. An absent cgroup or
		// any extant/reused PID needs a separate reconciliation protocol.

		if err := transitionProbeProcessesAbsent(ctx, prepared.Helper, launched.Process); err != nil {
			return err
		}
		cg, _, err := recoveryOpen(filepath.Join(persistentCgroup, prepared.OperationID), prepared.Cgroup, true, false)
		if err != nil {
			return err
		}
		defer cg.Close()
		if err = checkpointProbeResources(manifest)(ctx, p, prepared, launched); err != nil {
			return err
		}
		if err = transitionProbeProcessesAbsent(ctx, prepared.Helper, launched.Process); err != nil {
			return err
		}
		// Re-open the named identity after the slow backing/network verification.
		again, _, err := recoveryOpen(filepath.Join(persistentCgroup, prepared.OperationID), prepared.Cgroup, true, false)
		if err != nil {
			return err
		}
		return again.Close()
	}
}

// A reused numeric PID is conservatively ambiguous, even if start ticks differ.
func transitionProbeProcessesAbsent(ctx context.Context, helper, runtime ProcessIdentity) error {
	for _, identity := range []ProcessIdentity{helper, runtime} {
		if _, err := ownershipProcess(identity.PID); !os.IsNotExist(err) {
			return ErrRecoveryRequired
		}
	}
	return ctx.Err()
}
