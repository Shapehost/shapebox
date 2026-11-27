package securityepoch

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
)

// CapabilityKey is the optional node heartbeat capability that reports a node
// agent's compiled epoch and its node floor (docs/design/release-anti-rollback.md
// §3.6, slice A2). A node agent from before the capability sends none, and a control
// plane from before it stores it unread.
const CapabilityKey = "security_epoch"

// Report is the capability value. Floor is nil when the node's floor file is
// unreadable.
type Report struct {
	Version int  `json:"version"`
	Epoch   int  `json:"epoch"`
	Floor   *int `json:"floor"`
}

// ErrReport means a capability value is not a valid Report.
var ErrReport = errors.New("invalid security epoch report")

// ParseReport is the strict reader of the capability. It refuses an unknown or
// missing field, another version, and an epoch or floor outside 0..MaxEpoch.
func ParseReport(raw []byte) (Report, error) {
	var keys map[string]json.RawMessage
	if json.Unmarshal(raw, &keys) != nil || len(keys) != 3 {
		return Report{}, ErrReport
	}
	for _, k := range []string{"version", "epoch", "floor"} {
		if _, ok := keys[k]; !ok {
			return Report{}, ErrReport
		}
	}
	var r Report
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&r) != nil || d.Decode(&struct{}{}) != io.EOF || r.Version != 1 || r.Epoch < 0 || r.Epoch > MaxEpoch || (r.Floor != nil && (*r.Floor < 0 || *r.Floor > MaxEpoch)) {
		return Report{}, ErrReport
	}
	if bytes.Equal(bytes.TrimSpace(keys["epoch"]), []byte("null")) || bytes.Equal(bytes.TrimSpace(keys["version"]), []byte("null")) {
		return Report{}, ErrReport
	}
	return r, nil
}
