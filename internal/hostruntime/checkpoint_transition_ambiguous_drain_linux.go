//go:build linux

package hostruntime

import (
	"context"
	"os"
)

func transitionAmbiguousDisposeResources(ctx context.Context, p Profile, c TransitionAmbiguousDisposalCommand, drain bool) error {
	if !c.Valid() {
		return ErrInvalid
	}
	prepared := c.Retirement.Command.Prepared
	if _, err := ownershipProcess(prepared.Helper.PID); !os.IsNotExist(err) {
		return ErrRecoveryRequired
	}
	if _, err := transitionOwnedProcessesAbsent(ctx, "/proc", prepared.RuntimeUID); err != nil {
		return err
	}
	lock, err := checkpointProbePoolLock("/run/agents-cloud-helper-network.lock")
	if err != nil {
		return err
	}
	defer lock.Close()
	backing, err := pinCheckpointRecoveryBackingLocation(ctx, p, prepared, c.Retirement.Command.Execution.Request.Command.Manifest, true)
	if err != nil {
		return err
	}
	defer backing()
	resources, err := inspectRecoveryResourcesLocation(ctx, p, prepared, nil, false, true)
	if resources != nil {
		defer resources.close()
	}
	if err != nil {
		return err
	}
	if resources.cgroup != nil {
		if err = containedLeaf(int(resources.cgroup.Fd()), prepared.Cgroup); err != nil {
			return err
		}
		populated, err := containedPopulated(int(resources.cgroup.Fd()))
		if err != nil || populated {
			return ErrRecoveryRequired
		}
	}
	if _, err = transitionOwnedProcessesAbsent(ctx, "/proc", prepared.RuntimeUID); err != nil {
		return err
	}
	if _, err = ownershipProcess(prepared.Helper.PID); !os.IsNotExist(err) {
		return ErrRecoveryRequired
	}
	if !drain {
		return ctx.Err()
	}
	return drainRecoveryResources(ctx, p, prepared, resources)
}
func verifyTransitionAmbiguousDrained(ctx context.Context, p Profile, c TransitionAmbiguousDisposalCommand) error {
	if !c.Valid() {
		return ErrInvalid
	}
	if err := persistentDeleteResourcesAbsent(c.Retirement.Command.Prepared.OperationID); err != nil {
		return err
	}
	if _, err := transitionOwnedProcessesAbsent(ctx, "/proc", c.Retirement.Command.Prepared.RuntimeUID); err != nil {
		return err
	}
	return transitionNeverNetworkAbsent(ctx, p, c.Retirement.Command.Execution.Request.Command)
}
