package upgradegrant

// SettlementAck identifies a committed completion across heartbeat retries.
// The caller must independently authenticate the control-plane result.
// An inventory echo or startup acknowledgement cannot supply this evidence.
type SettlementAck struct {
	Node   string
	Report Terminal
}

// Matches compares the acknowledgement with the enrolled node and the
// completed report retained by the installation.
func (a SettlementAck) Matches(node string, report Terminal) bool {
	return heartbeatID.MatchString(node) && report.Valid() && a.Node == node && a.Report == report
}
