package serviceinstall

import "slices"

// These are projections of independently verified class (ii) records, not a
// journal format. The reader must enumerate every directory, verify the full
// records (including the file, generation and release proofs), and hash the
// actual receipt bytes. A nil enumeration means the scan was not established.
type upgradeReplayHistory struct {
	InstallReceiptSHA256 string
	Attempts             []upgradeReplayAttempt
	// Requires proof of absence or reconciliation with a completed receipt.
	// An unreadable, torn or unaccounted pending marker is never resolved.
	PendingResolved bool
}

type upgradeReplayAttempt struct {
	AuthorizationID               string
	Sequence                      int
	DirectoryPlanSHA256           string
	ReviewedPlan, Intent, Receipt upgradeReplayBinding
	Stages                        []string
	ReceiptSHA256                 string
	Outcome                       string
	// Checked separately from decoded stages. Even an empty reopen marker
	// rules out a rolled-back outcome.
	ReopenAbsent bool
}

type upgradeReplayBinding struct {
	FromReceiptSHA256, PlanSHA256, AuthorizationSHA256 string
}

// consumedUpgradeAuthorizations derives upgradePlanEvidence.Consumed for a
// new attempt only. The expected head comes from the independently checked
// installation, never the last element of this scan. No partial result may
// escape a failed scan.
func consumedUpgradeAuthorizations(history upgradeReplayHistory, expectedHead string) (upgradeConsumption, error) {
	head := history.InstallReceiptSHA256
	if !validHash(head) || history.Attempts == nil || !history.PendingResolved {
		return nil, ErrRecoveryRequired
	}
	receipts := map[string]bool{head: true}
	plans := make(map[string]bool)
	ids := make(map[string]bool)
	used := make(upgradeConsumption)
	for i, a := range history.Attempts {
		b := a.Intent
		if a.Sequence != i+1 || b.FromReceiptSHA256 != head || b != a.ReviewedPlan || b != a.Receipt ||
			!validHash(b.PlanSHA256) || b.PlanSHA256 != a.DirectoryPlanSHA256 || plans[b.PlanSHA256] ||
			!validHash(b.AuthorizationSHA256) || !validHash(a.ReceiptSHA256) || receipts[a.ReceiptSHA256] ||
			!a.settled() {
			return nil, ErrRecoveryRequired
		}
		// A second signed envelope can have different bytes yet reuse a
		// consumed authorization ID. Reject either form of reuse.
		if _, duplicate := used[b.AuthorizationSHA256]; duplicate || !upgradeID.MatchString(a.AuthorizationID) || ids[a.AuthorizationID] {
			return nil, ErrRecoveryRequired
		}
		ids[a.AuthorizationID] = true
		used[b.AuthorizationSHA256] = a.AuthorizationID
		plans[b.PlanSHA256] = true
		head = a.ReceiptSHA256
		receipts[head] = true
	}
	if head != expectedHead {
		return nil, ErrRecoveryRequired
	}
	return used, nil
}

// Both the interrupted reader and settled replay use this same window.
// The swap may fail before swapped is recorded, but rollback intent
// cannot follow admission_reopen_intent or precede swap_intent.
func upgradeRollbackPredecessor(forwardCount int) string {
	stages := [...]string{"swap_intent", "swapped", "helper_started", "helper_verified"}
	index := forwardCount - 6
	if index < 0 || index >= len(stages) {
		return ""
	}
	return stages[index]
}

func (a upgradeReplayAttempt) settled() bool {
	// §3.4 starts durable records at stage 2. A verified rollback may
	// terminate any uninterrupted prefix through stage 10.
	beforeReopen := []string{"intent", "staged", "admission_closed", "helper_quiescent",
		"helper_stopped", "swap_intent", "swapped", "helper_started", "helper_verified"}
	switch a.Outcome {
	case "rolled_back":
		forward := a.Stages
		// Preserve earlier forward-only receipts. If retained, rollback_intent
		// must be the final linked record covered by the receipt digest.
		if n := len(forward); n > 0 && forward[n-1] == "rollback_intent" {
			forward = forward[:n-1]
			if upgradeRollbackPredecessor(len(forward)) == "" {
				return false
			}
		}
		n := len(forward)
		return a.ReopenAbsent && n > 0 && n <= len(beforeReopen) && slices.Equal(forward, beforeReopen[:n])
	case "completed":
		return !a.ReopenAbsent && slices.Equal(a.Stages, append(beforeReopen,
			"admission_reopen_intent", "node_started", "node_verified", "completed"))
	default:
		return false
	}
}
