package upgradegrant

import jsonv2 "encoding/json/v2"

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

// MatchesHeartbeat compares an authenticated heartbeat reply to the
// completed report submitted on that request. An inventory echo by itself
// never establishes settlement. Callers still own peer and marker checks.
func (a SettlementAck) MatchesHeartbeat(raw []byte, sequence int64, generation string) bool {
	const field = "service_upgrade_settlement"
	if sequence <= 0 || len(raw) == 0 || len(raw) > 64<<10 {
		return false
	}
	fields, ok := upgradeFields(raw, "id", "state", "sequence", "linux_smoke_current", "capabilities", field)
	var id, state string
	var seq int64
	if !ok || jsonv2.Unmarshal(fields["id"], &id) != nil ||
		jsonv2.Unmarshal(fields["sequence"], &seq) != nil || seq != sequence ||
		jsonv2.Unmarshal(fields["state"], &state) != nil || (state != "Validating" && state != "Ready") {
		return false
	}
	if smoke, present := fields["linux_smoke_current"]; present && string(smoke) != "true" && string(smoke) != "false" {
		return false
	}
	report, ok := ParseTerminal(fields[field])
	if !ok || !a.Matches(id, report) {
		return false
	}
	echo, observed, _, ok := ParseTerminalCapabilities(fields["capabilities"])
	return ok && echo == report && observed == generation
}
