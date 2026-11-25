package localhelper

import (
	"time"

	"github.com/ccycv/agents-cloud/internal/executiongrant"
)

// CKP-18: a receipt an executor returns is already durable. Its outcome is
// decided by the receipt, not by when the response is built, so a handler
// re-verifies the grant at the receipt's own completion time instead of now.
// Entry is still refused at now, before anything executes.

// receiptWithinGrant reports whether a receipt stamped at completedAt was
// completed inside its execution window: at or after the grant's issue time
// and before until, the earlier of the grant's and the preparation's expiry.
func receiptWithinGrant(g executiongrant.Grant, completedAt, until time.Time) bool {
	return !completedAt.Before(g.Payload.IssuedAt) && completedAt.Before(until)
}

// executionUntil returns the end of an execution window: the earlier of the
// grant's and the preparation's expiry.
func executionUntil(g executiongrant.Grant, preparationExpires time.Time) time.Time {
	if preparationExpires.Before(g.Payload.ExpiresAt) {
		return preparationExpires
	}
	return g.Payload.ExpiresAt
}
