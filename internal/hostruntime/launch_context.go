package hostruntime

import (
	"context"
	"time"
)

// Keep the service's runtime values and the original budget through launch.
// A disconnect also cancels expensive preflight work, but cannot interrupt
// recording the outcome of an already committed launch.
func persistentLaunchContexts(service, request context.Context) (launch, preflight context.Context, release context.CancelFunc) {
	deadline := time.Now().Add(90 * time.Second)
	if d, ok := request.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	launch, endLaunch := context.WithDeadline(service, deadline)
	preflight, endPreflight := context.WithCancel(launch)
	stop := context.AfterFunc(request, endPreflight)
	if request.Err() != nil {
		endPreflight()
	}
	return launch, preflight, func() { stop(); endPreflight(); endLaunch() }
}

// AfterFunc can still be queued. Sample the request directly before writing
// an intent or crossing a launch boundary.
func launchAdmissionError(request, launch context.Context) error {
	if err := request.Err(); err != nil {
		return err
	}
	return launch.Err()
}

// Inspect finishes with local runtime and pidfd checks that cannot be
// interrupted. Discard a late success before recording a running boot.
// The launch context retains the deadline even after caller disconnect.
func inspectLaunch(launch context.Context, session persistentBackend) (Evidence, error) {
	evidence, err := session.Inspect(launch)
	if err != nil {
		return Evidence{}, err
	}
	if err = launch.Err(); err != nil {
		return Evidence{}, err
	}
	// The timer callback may still be queued at the boundary.
	if d, ok := launch.Deadline(); ok && !time.Now().Before(d) {
		return Evidence{}, context.DeadlineExceeded
	}
	return evidence, nil
}
