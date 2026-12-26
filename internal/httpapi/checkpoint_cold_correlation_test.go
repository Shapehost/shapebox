package httpapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/telemetry"
)

func TestColdAdmissionCorrelation(t *testing.T) {
	id := func(d string) string { return strings.Repeat(d, 32) }
	cold := machines.CheckpointColdOperation{MachineID: "target", NodeID: "node", OperationID: id("1"),
		ContainedRecoveryCommand: &hostruntime.CheckpointColdContainedRecoveryCommand{OperationID: id("2")},
		LaunchRecoveryCommand:    &hostruntime.CheckpointColdLaunchRecoveryCommand{OperationID: id("3")},
		DisposalCommand:          &hostruntime.CheckpointColdDisposalCommand{OperationID: id("4")},
	}
	for action, want := range map[string]string{
		"machine.checkpoint.cold-recover":           id("1"),
		"machine.checkpoint.cold-recover-contained": id("2"),
		"machine.checkpoint.cold-recover-uncertain": id("3"),
		"machine.checkpoint.cold-dispose":           id("4"),
	} {
		t.Run(action, func(t *testing.T) {
			for _, missing := range []bool{false, true} {
				v := cold
				if missing {
					v.ContainedRecoveryCommand = nil
					v.LaunchRecoveryCommand = nil
					v.DisposalCommand = nil
				}
				next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { writeColdAdmission(w, r, action, v, true) })
				r := httptest.NewRequest("POST", "/", nil)
				called := false
				telemetry.Middleware(next, nil, func(r *http.Request, req *telemetry.Request, status int, _ time.Duration) {
					called = true
					c, typ := req.Snapshot()
					op := want
					if missing && action != "machine.checkpoint.cold-recover" {
						op = ""
					}
					if typ != action || status != http.StatusAccepted || c != (telemetry.Correlation{Operation: op, Machine: "target", Node: "node"}) {
						t.Fatalf("missing=%t got %v %q %d", missing, c, typ, status)
					}
					if op != "" && telemetry.SpanFrom(r.Context()).Trace != op {
						t.Fatal("trace does not match admission")
					}
				}).ServeHTTP(httptest.NewRecorder(), r)
				if !called {
					t.Fatal("missing request event")
				}
			}
		})
	}
}
