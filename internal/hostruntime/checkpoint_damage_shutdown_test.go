package hostruntime

import (
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/guestprotocol"
)

func TestDamageShutdownPhases(t *testing.T) {
	v := observationFixture()
	intent := ShutdownEvidence{Version: 1, StartOperationID: v.OperationID, StartCommandSHA256: v.CommandSHA256, GuestBootID: v.GuestBootID, StopOperationID: strings.Repeat("eb", 16)}
	q := guestprotocol.ShutdownRequest{Version: 1, StartOperationID: v.OperationID, StartCommandSHA256: v.CommandSHA256, GuestBootID: v.GuestBootID, StopOperationID: intent.StopOperationID, AgentEpoch: strings.Repeat("ac", 16)}
	request := intent
	request.AgentEpoch, request.RequestSHA256 = q.AgentEpoch, q.SHA256()
	graceful := request
	code := 0
	graceful.ExitCode = &code
	graceful.GuestAccepted, graceful.GuestDrained, graceful.GuestSynced, graceful.ProcessExited = true, true, true, true
	graceful.Outcome = "guest_shutdown_observed"
	if !graceful.validFor(v) {
		t.Fatal("invalid graceful stop")
	}
	phases := shutdownPhases(graceful, true)
	if len(phases) != 2 || phases["intent"] != intent || phases["request"] != request {
		t.Fatal("guest evidence leaked into earlier phases")
	}
	fallback := intent
	fallback.Outcome = "unconfirmed_exit"
	forced := fallback
	forced.ProcessExited, forced.Forced, forced.Outcome = true, true, "forced_termination"
	phases = shutdownPhases(forced, false)
	if !forced.validFor(v) || len(phases) != 2 || phases["fallback"] != fallback || phases["intent"] != intent {
		t.Fatal("missing forced fallback")
	}
	early := fallback
	early.ProcessExited = true
	if !early.validFor(v) || len(shutdownPhases(early, false)) != 1 || shutdownPhases(early, true)["fallback"] != fallback {
		t.Fatal("unconfirmed exit phases")
	}
}
