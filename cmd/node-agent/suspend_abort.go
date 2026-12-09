package main

import (
	"context"
	"errors"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/localhelper"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/nodeclient"
)

// nodeSuspendAbort calls the helper's suspend abort (CKP-105 follow-up S3)
// for the node's delivery (S4). The helper's typed final refusals become
// *nodeclient.SuspendAbortRefused, which the node reports to the control
// plane; "undecided" (a Firecracker API call still unanswered) and every
// other error leave the abort to be retried.
func nodeSuspendAbort(ctx context.Context, socket string, c hostruntime.SuspendAbortCommand, g executiongrant.Grant) (hostruntime.SuspendAbortResult, error) {
	r, err := localhelper.RuntimeSuspendAbort(ctx, socket, c, g)
	if err == nil {
		return r, nil
	}
	for _, typed := range []struct {
		err     error
		refusal string
	}{{localhelper.ErrSuspendAbortStale, machines.SuspendAbortRefusedStale}, {localhelper.ErrSuspendAbortTraced, machines.SuspendAbortRefusedTraced}, {localhelper.ErrSuspendAbortOwnerLost, machines.SuspendAbortRefusedOwnerLost}} {
		if errors.Is(err, typed.err) {
			return hostruntime.SuspendAbortResult{}, &nodeclient.SuspendAbortRefused{Refusal: typed.refusal, Err: err}
		}
	}
	return hostruntime.SuspendAbortResult{}, err
}

// nodeSuspendAbortLookup is the node's one journal lookup of an abort.
func nodeSuspendAbortLookup(ctx context.Context, socket string, c hostruntime.SuspendAbortCommand) (hostruntime.SuspendAbortResult, bool, error) {
	reply, err := localhelper.RuntimeSuspendAbortLookup(ctx, socket, c)
	if err != nil || !reply.Found {
		return hostruntime.SuspendAbortResult{}, false, err
	}
	return *reply.Result, true, nil
}
