//go:build linux

package hostruntime

import (
	"context"
	"io"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

// prepareCleanupReport performs one inspection. The node transports opaque
// bytes. Return the exact report after releasing the owner lock so that a
// lost acknowledgement can be retried without another read or challenge.
func (f *PersistentFleet) prepareCleanupReport(ctx context.Context, t CleanupDamageTarget, public string, continuation *cleanupContinuation, grant func(context.Context, []byte) (io.ReadCloser, error), observe func(context.Context, Profile) (checkpoint.Compatibility, error)) ([]byte, error) {
	if grant == nil {
		return nil, ErrInvalid
	}
	if continuation != nil {
		pinned := *continuation
		continuation = &pinned
	}
	q, d, err := f.inspectGrantedCleanupDamage(ctx, t, public, continuation, func(call context.Context, challenge string) (io.ReadCloser, error) {
		first, previous := challenge, ""
		if continuation != nil {
			first, previous = continuation.First, continuation.Previous
		}
		query, err := cleanupGrantRequest(t, challenge, first, previous)
		if err != nil {
			return nil, err
		}
		return grant(call, query)
	}, observe)
	if err != nil {
		return nil, err
	}
	return cleanupReportMessage(q, d)
}
