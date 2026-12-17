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
