package guestpreview

import (
	"strings"
	"testing"
	"time"
)

func fixture() Discovery {
	return Discovery{Version: Version, Runtime: Runtime{ProjectID: strings.Repeat("1", 32), MachineID: strings.Repeat("2", 32), AssignmentID: strings.Repeat("3", 32), StartOperationID: strings.Repeat("4", 32), StartCommandSHA256: strings.Repeat("5", 64), NodeID: "node-1", NodeGenerationSHA256: strings.Repeat("6", 64), MachineGeneration: 1, AssignmentEpoch: 1}, Target: Target{Port: 8080, Protocol: ProtocolHTTP}, RouteID: strings.Repeat("7", 32), ChallengeID: strings.Repeat("8", 32)}
}
func TestDiscoveryExactBinding(t *testing.T) {
	d := fixture()
	h, e := d.SHA256()
	if e != nil {
		t.Fatal(e)
	}
	r := DiscoveryResult{Version: Version, Discovery: d, RequestSHA256: h, Epochs: Epochs{GuestBootID: "11111111-1111-1111-1111-111111111111", AgentEpoch: strings.Repeat("9", 32)}}
	if !r.ValidFor(d) {
		t.Fatal("valid result rejected")
	}
	for _, mutate := range []func(*Discovery){func(d *Discovery) { d.Port++ }, func(d *Discovery) { d.ChallengeID = strings.Repeat("0", 32) }, func(d *Discovery) { d.MachineGeneration++ }, func(d *Discovery) { d.RouteID = strings.Repeat("a", 32) }} {
		v := d
		mutate(&v)
		if r.ValidFor(v) {
			t.Fatal("changed discovery accepted")
		}
	}
	r.AgentEpoch = ""
	if r.ValidFor(d) {
		t.Fatal("missing actual epoch")
	}
}
func TestTargetAndLeaseBounds(t *testing.T) {
	for _, p := range []uint16{1, 1023, 65535} {
		if (Target{p, ProtocolHTTP}).Validate() != nil {
			t.Fatal("contract port rejected")
		}
	}
	for _, p := range []Target{{0, ProtocolHTTP}, {8080, "https"}, {8080, "http://127.0.0.1"}} {
		if p.Validate() == nil {
			t.Fatal("invalid target")
		}
	}
	d := fixture()
	now := time.Now().UTC()
	q := Request{Version: Version, Action: "open", Identity: Identity{Runtime: d.Runtime, Target: d.Target, Epochs: Epochs{GuestBootID: "11111111-1111-1111-1111-111111111111", AgentEpoch: strings.Repeat("9", 32)}, RouteID: d.RouteID, AttachmentID: strings.Repeat("a", 32)}, ExpiresAt: now.Add(MaxLease)}
	if !q.ValidAt(now) || q.ValidAt(time.Time{}) || q.ValidAt(q.ExpiresAt) {
		t.Fatal("lease boundary")
	}
	a, _ := q.SHA256()
	q.Action = "renew"
	b, _ := q.SHA256()
	if a == b {
		t.Fatal("actions not bound")
	}
	q.ExpiresAt = q.ExpiresAt.Add(time.Nanosecond)
	if q.ValidAt(now) {
		t.Fatal("overlong lease")
	}
	q.Action = "close"
	if q.Validate() == nil {
		t.Fatal("unsupported action")
	}
}
