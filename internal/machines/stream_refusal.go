package machines

import "fmt"

// Typed browser-stream refusals. Each wraps ErrConflict, so HTTP mappings and
// errors.Is(e, ErrConflict) callers are unchanged; the browser stream gateways
// turn them into typed WebSocket close reasons.
//
// The store returns one of these only after it has established, in the same
// transaction, that the principal owns the resource (user, auth session and
// project membership). A foreign, unknown or unauthorized resource, and an
// unknown, malformed or foreign ticket, still return ErrUnauthorized or
// ErrInvalid, which the gateways report as one indistinguishable
// "unauthorized" reason.
var (
	// ErrAttachmentBusy: another attachment is live. Desktop: one per machine
	// across every session and mode. Terminal: one per terminal. File stream:
	// one per transfer. The presented ticket is not consumed.
	ErrAttachmentBusy = fmt.Errorf("%w: another attachment is live", ErrConflict)
	// ErrTicketExpired: the principal's own ticket for this resource expired
	// before it was presented.
	ErrTicketExpired = fmt.Errorf("%w: ticket expired", ErrConflict)
	// ErrTicketUsed: the principal's own ticket for this resource was already
	// consumed.
	ErrTicketUsed = fmt.Errorf("%w: ticket already used", ErrConflict)
	// ErrStreamRevoked: the session was revoked, or the stream's attachment is
	// no longer live (revoked, released or its lease lapsed).
	ErrStreamRevoked = fmt.Errorf("%w: stream access revoked", ErrConflict)
	// ErrStreamEnded: the session or transfer is closed, finished, canceled or
	// past its access window. A new session is needed.
	ErrStreamEnded = fmt.Errorf("%w: session ended", ErrConflict)
	// ErrGenerationChanged: the machine's runtime (node, start operation,
	// assignment or generation) changed after the session was created.
	ErrGenerationChanged = fmt.Errorf("%w: machine runtime generation changed", ErrConflict)
)
