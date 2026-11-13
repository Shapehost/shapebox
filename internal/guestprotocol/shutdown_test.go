package guestprotocol

import (
	"strings"
	"testing"
)

func shutdownFixture() ShutdownRequest {
	return ShutdownRequest{Version: 1, StopOperationID: strings.Repeat("a", 32), StartOperationID: strings.Repeat("b", 32), StartCommandSHA256: strings.Repeat("c", 64), GuestBootID: "01234567-89ab-cdef-0123-456789abcdef", AgentEpoch: strings.Repeat("d", 32)}
}
func TestShutdownIdentityAndAcknowledgement(t *testing.T) {
	q := shutdownFixture()
	if !q.Valid() {
		t.Fatal("fixture")
	}
	result := ShutdownResult{Version: 1, RequestSHA256: q.SHA256(), StopOperationID: q.StopOperationID, StartOperationID: q.StartOperationID, GuestBootID: q.GuestBootID, AgentEpoch: q.AgentEpoch, Accepted: true, Drained: true, Synced: true}
	if result.ValidateFor(q) != nil {
		t.Fatal("bound acknowledgement rejected")
	}
	for _, change := range []func(*ShutdownRequest){func(r *ShutdownRequest) { r.StartCommandSHA256 = strings.Repeat("e", 64) }, func(r *ShutdownRequest) { r.AgentEpoch = strings.Repeat("e", 32) }, func(r *ShutdownRequest) { r.StopOperationID = strings.Repeat("e", 32) }, func(r *ShutdownRequest) { r.GuestBootID = "11234567-89ab-cdef-0123-456789abcdef" }} {
		other := q
		change(&other)
		if result.ValidateFor(other) == nil {
			t.Fatal("cross identity acknowledgement accepted")
		}
	}
	result.Synced = false
	if result.ValidateFor(q) == nil {
		t.Fatal("incomplete acknowledgement accepted")
	}
	q.StopOperationID = q.StartOperationID
	if q.Valid() {
		t.Fatal("start ID reused as stop")
	}
}
