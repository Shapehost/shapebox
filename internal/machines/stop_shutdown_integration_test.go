//go:build integration

package machines

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/guestprotocol"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

func TestStopCompletionBindsEmbeddedShutdownToRequestedStop(t *testing.T) {
	for _, matching := range []bool{false, true} {
		name := "other_stop"
		if matching {
			name = "exact_stop"
		}
		t.Run(name, func(t *testing.T) {
			s, db, ctx, cert, c := observationFixture(t)
			running := runtimeReport(c, "running", true)
			if _, _, e := s.ObserveRuntime(ctx, cert, running); e != nil {
				t.Fatal(e)
			}
			stop, _, e := s.Stop(ctx, "operator", "project", c.MachineID, "shutdown-stop")
			if e != nil {
				t.Fatal(e)
			}
			stopID := stop.OperationID
			if !matching {
				stopID = strings.Repeat("f", 32)
				if stopID == stop.OperationID {
					stopID = strings.Repeat("e", 32)
				}
			}
			q := guestprotocol.ShutdownRequest{Version: 1, StopOperationID: stopID, StartOperationID: c.OperationID, StartCommandSHA256: c.SHA256(), GuestBootID: running.Status.GuestBootID, AgentEpoch: strings.Repeat("d", 32)}
			exit := 0
			evidence := &hostruntime.ShutdownEvidence{Version: 1, StopOperationID: q.StopOperationID, StartOperationID: q.StartOperationID, StartCommandSHA256: q.StartCommandSHA256, GuestBootID: q.GuestBootID, AgentEpoch: q.AgentEpoch, RequestSHA256: q.SHA256(), GuestAccepted: true, GuestDrained: true, GuestSynced: true, ProcessExited: true, ExitCode: &exit, Outcome: "guest_shutdown_observed"}
			stopped := running
			stopped.ReportKey = strings.Repeat("4", 32)
			stopped.ObservedAt = time.Now().UTC()
			stopped.Status.State = "stopped"
			stopped.Status.StoppedAt = &stopped.ObservedAt
			stopped.Status.Evidence.CleanupVerified = true
			stopped.Status.Shutdown = evidence
			if !stopped.Status.ValidObservation() {
				t.Fatal("fixture must be structurally valid")
			}
			if _, _, e = s.ObserveRuntime(ctx, cert, stopped); e != nil {
				t.Fatal(e)
			}
			input := StopResult{StopOperationID: stop.OperationID, CommandSHA256: c.SHA256(), Status: stopped.Status}
			result, replay, e := s.CompleteStop(ctx, cert, input)
			if matching {
				if e != nil || replay || !result.ComputeReleased {
					t.Fatal("matching shutdown completion", result, e)
				}
				if _, replay, e = s.CompleteStop(ctx, cert, input); e != nil || !replay {
					t.Fatal("exact replay", e)
				}
			} else {
				if !errors.Is(e, ErrInvalid) {
					t.Fatal("other stop evidence accepted", e)
				}
				var retained bool
				if e = db.QueryRowContext(ctx, `SELECT s.completed_at IS NULL AND r.compute_released_at IS NULL AND r.released_at IS NULL FROM machine_stops s JOIN machine_reservations r ON r.machine_id=s.machine_id WHERE s.operation_id=$1`, stop.OperationID).Scan(&retained); e != nil || !retained {
					t.Fatal("rejected evidence released compute", e)
				}
			}
		})
	}
}
