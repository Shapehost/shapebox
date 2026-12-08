package localhelper

import (
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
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

// executedReceiptAt returns the time at which the grant must hold for a
// receipt returned by an executor that decides replay inside its own call
// (CKP-100: cold and prelaunch-abort). The replay marker is set only by the
// executor from its own durable receipt for the same command; no request
// carries it. A fresh receipt binds at its own completion stamp, which must
// lie inside the execution window; a replayed receipt ran under an earlier
// grant, nothing ran under this one, so it binds at entry. ok is false when a
// marker does not name the returned receipt or a fresh stamp is outside the
// window.
func executedReceiptAt[R any](o hostruntime.ExecutedReceipt[R], g executiongrant.Grant, completedAt, entered, until time.Time) (time.Time, bool) {
	if o.ExistingResultSHA256 == "" {
		return completedAt, receiptWithinGrant(g, completedAt, until)
	}
	if o.Replayed() {
		return entered, true
	}
	return time.Time{}, false
}
