package hostruntime

import (
	"context"
	"fmt"
	"github.com/ccycv/agents-cloud/internal/guestprotocol"
	"testing"
	"time"
)

func TestCheckpointClockSyncRequiresFreshPureAcknowledgementAndObservation(t *testing.T) {
	for _, kind := range []string{"valid", "mixed", "wrong_ack", "stale_ack", "stale_clock", "bad_exec"} {
		t.Run(kind, func(t *testing.T) {
			instant := time.Date(2026, 11, 14, 20, 0, 0, 123, time.UTC)
			clock := instant
			calls := 0
			err := checkpointSyncClock(context.Background(), func(_ context.Context, q guestprotocol.Request) (guestprotocol.Response, error) {
				calls++
				r := guestprotocol.Response{Version: 1, ID: q.ID}
				if calls == 1 {
					if q.Op != "clock_sync" || q.Clock == nil || q.Exec != nil || q.Clock.UnixSeconds != instant.Unix() {
						t.Fatal("wrong sync request")
					}
					value := *q.Clock
					r.Clock = &value
					switch kind {
					case "mixed":
						r.Exec = &guestprotocol.ExecResult{}
					case "wrong_ack":
						r.Clock.UnixSeconds--
					case "stale_ack":
						clock = clock.Add(4 * time.Second)
					}
				} else {
					if q.Op != "exec" || q.Clock != nil || q.Exec == nil || len(q.Exec.Argv) != 3 || q.Exec.Argv[2] != "+%s" {
						t.Fatal("wrong clock observation request")
					}
					seconds := instant.Unix()
					if kind == "stale_clock" {
						seconds -= 30
					}
					r.Exec = &guestprotocol.ExecResult{Stdout: []byte(fmt.Sprintf("%d\n", seconds))}
					if kind == "bad_exec" {
						r.Exec.Truncated = true
					}
				}
				return r, nil
			}, func() time.Time { return clock })
			if kind == "valid" {
				if err != nil || calls != 2 {
					t.Fatal(err, calls)
				}
			} else if err == nil {
				t.Fatal("unsafe clock evidence accepted")
			}
			if (kind == "mixed" || kind == "wrong_ack" || kind == "stale_ack") && calls != 1 {
				t.Fatal("continued after invalid acknowledgement")
			}
		})
	}
}
func TestCheckpointClockCapabilityRejectsMixedResponse(t *testing.T) {
	r := guestprotocol.Response{Version: 1, ID: "ready", Capabilities: []string{"exec-v1", "clock-sync-v1"}}
	if !checkpointClockReady(r, "ready") {
		t.Fatal("valid readiness refused")
	}
	r.Clock = &guestprotocol.ClockRequest{}
	if checkpointClockReady(r, "ready") {
		t.Fatal("mixed readiness accepted")
	}
}
