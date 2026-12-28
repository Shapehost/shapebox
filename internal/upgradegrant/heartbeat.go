package upgradegrant

import (
	"bytes"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"regexp"
)

// Pending is the class (ii) service_upgrade capability before completion.
// It carries neither a terminal receipt nor an outcome.
type Pending struct {
	Authorization string `json:"authorization_sha256"`
	Plan          string `json:"plan_sha256"`
}

func (p Pending) Valid() bool {
	return receiptDigest.MatchString(p.Authorization) && receiptDigest.MatchString(p.Plan)
}

// ParsePending accepts either member order. The v2 decoder rejects duplicate
// names and matches field names case-sensitively. A null or absent required
// member leaves an invalid empty digest.
func ParsePending(raw []byte) (Pending, bool) {
	var p Pending
	if len(raw) == 0 || len(raw) > 16<<10 ||
		jsonv2.Unmarshal(raw, &p, jsonv2.RejectUnknownMembers(true)) != nil || !p.Valid() {
		return Pending{}, false
	}
	return p, true
}

// HeartbeatAck is a local observation for one agent invocation. The reader
// must bind it to the active upgrade and independently verified generation.
// It cannot establish qualification or terminal report acceptance.
type HeartbeatAck struct {
	Version    int     `json:"version"`
	Node       string  `json:"node_id"`
	Invocation string  `json:"invocation_id"`
	Generation string  `json:"generation_sha256"`
	Sequence   int64   `json:"sequence"`
	Pending    Pending `json:"service_upgrade"`
}

var heartbeatID = regexp.MustCompile(`^[0-9a-f]{32}$`)

func (a HeartbeatAck) Valid() bool {
	return a.Version == 1 && heartbeatID.MatchString(a.Node) &&
		heartbeatID.MatchString(a.Invocation) && a.Invocation != "00000000000000000000000000000000" &&
		receiptDigest.MatchString(a.Generation) && a.Sequence > 0 && a.Pending.Valid()
}

// ParseHeartbeatAck requires the exact compact encoding, including member
// order and the absence of a trailing newline.
func ParseHeartbeatAck(raw []byte) (HeartbeatAck, bool) {
	var a HeartbeatAck
	if len(raw) == 0 || len(raw) > 16<<10 || json.Unmarshal(raw, &a) != nil || !a.Valid() {
		return HeartbeatAck{}, false
	}
	canonical, err := json.Marshal(a)
	if err != nil || !bytes.Equal(raw, canonical) {
		return HeartbeatAck{}, false
	}
	return a, true
}
