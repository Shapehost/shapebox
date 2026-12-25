package teardownproof

import "context"

// RetainedRequest describes one original installation observed under the
// DATA lock. Index is zero-based in the complete witnessed history. The
// digests identify the teardown plan and receipt, not the installer plan
// or qualification receipt. The request supplies no trusted authority.
type RetainedRequest struct {
	Index, Count              int
	PlanSHA256, ReceiptSHA256 string
	Installation              Installation
}

// RetainedDisclosureCheck compares one historical disclosure. A complete
// review requires every position between two matching witnessed heads.
// No result can replace a live control-plane check or authorize apply.
type RetainedDisclosureCheck func(context.Context, RetainedRequest) bool
