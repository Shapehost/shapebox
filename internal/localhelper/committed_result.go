package localhelper

import (
	"time"

	"github.com/ccycv/agents-cloud/internal/executiongrant"
)

// committedResultInstant returns the instant at which a handler re-verifies the
// signed grant for a result the protected runtime has already made durable.
//
// Every mutation handler verifies its grant against the current time before it
// starts work and bounds execution with the grant deadline, so no operation can
// start or mutate after expiry. Once the runtime returns a committed receipt,
// re-verifying against the response instant would only convert durable work
// into a failure. Like the control plane's issued-window acceptance, the grant
// is instead judged at the receipt's own completion time, which must fall
// before both the grant expiry and the execution deadline.
//
// A receipt completed before this grant was issued was committed under earlier
// authority and is only being returned again (an exact existing-result replay);
// it is judged at the grant's issue time. Paths whose results must be fresh keep
// their separate completed-not-before-issue checks.
func committedResultInstant(g executiongrant.Grant, completed, until time.Time) (time.Time, bool) {
	if completed.IsZero() || g.Payload.IssuedAt.IsZero() {
		return time.Time{}, false
	}
	at := completed.UTC()
	if at.Before(g.Payload.IssuedAt) {
		at = g.Payload.IssuedAt.UTC()
	}
	return at, at.Before(until) && at.Before(g.Payload.ExpiresAt)
}

// committedResultAuthorized combines committedResultInstant with the caller's
// exact grant verification evaluated at that instant.
func committedResultAuthorized(g executiongrant.Grant, completed, until time.Time, verifyAt func(time.Time) error) bool {
	at, ok := committedResultInstant(g, completed, until)
	return ok && verifyAt(at) == nil
}
