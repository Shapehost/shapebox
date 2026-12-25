package upgradegrant

// ReplayBinding and JournalReceipt describe the private offline journal.
// Field order and names are part of the receipt digest. This projection
// alone cannot establish that an upgrade was completed.
type ReplayBinding struct {
	FromReceiptSHA256, PlanSHA256, AuthorizationSHA256 string
}

type JournalReceipt struct {
	Binding         ReplayBinding
	Stages          []string
	LastStageSHA256 string
	Outcome         string
}

// CompletedStages returns a fresh slice in journal order.
func CompletedStages() []string {
	return []string{"intent", "staged", "admission_closed", "helper_quiescent",
		"helper_stopped", "swap_intent", "swapped", "helper_started", "helper_verified",
		"admission_reopen_intent", "node_started", "node_verified", "completed"}
}
