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

func TestCheckpointAdmissionCorrelation(t *testing.T) {
	id := func(digit string) string { return strings.Repeat(digit, 32) }
	v := machines.CheckpointOperation{
		ID: id("a"), MachineID: "machine", NodeID: "node",
		ResumeCommand:       &machines.Command{OperationID: id("2")},
		AbortCommand:        &hostruntime.CheckpointAbortCommand{OperationID: id("3")},
		SuspendAbortCommand: &hostruntime.SuspendAbortCommand{OperationID: id("4")},
		CleanupCommand:      &hostruntime.CheckpointCleanupCommand{OperationID: id("8")},
		CollectCommand:      &hostruntime.CheckpointCollectCommand{OperationID: id("6")},
	}
	v.Discovery.Source.StartOperationID = id("b")
	v.Discovery.Source.SuspendOperationID = id("1")
	for _, tc := range []struct{ resource, action, operation string }{
		{"machines", "suspend", id("1")},
		{"machines", "resume", id("2")},
		{"machines", "checkpoint-abort", id("3")},
		{"machines", "checkpoint-suspend-abort", id("4")},
		{"machines", "checkpoint-delete", id("5")},
		{"checkpoints", "collect", id("6")},
		{"checkpoints", "cancel", id("7")},
		{"checkpoints", "discovery-refresh", ""},
	} {
		t.Run(tc.action, func(t *testing.T) {
			p := []string{"project", tc.resource, "target", tc.action}
			for _, complete := range []bool{true, false} {
				result, op := v, tc.operation
				if tc.action == "cancel" || tc.action == "checkpoint-delete" {
					result.AdmissionOperationID = tc.operation
				}
				if !complete {
					result = machines.CheckpointOperation{MachineID: v.MachineID, NodeID: v.NodeID}
					op = ""
				}
				var initial, trace, typ string
				var got telemetry.Correlation
				next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					initial = telemetry.SpanFrom(r.Context()).Trace
					annotateCheckpointAdmission(r, p, &result)
					w.WriteHeader(http.StatusAccepted)
				})
				r := httptest.NewRequest(http.MethodPost, "/", nil)
				r.Header.Set(telemetry.OperationHeader, id("c"))
				telemetry.Middleware(next, nil, func(r *http.Request, req *telemetry.Request, _ int, _ time.Duration) {
					got, typ = req.Snapshot()
					trace = telemetry.SpanFrom(r.Context()).Trace
				}).ServeHTTP(httptest.NewRecorder(), r)
				want := telemetry.Correlation{Operation: op, Machine: v.MachineID, Node: v.NodeID}
				wantTrace := op
				if wantTrace == "" {
					wantTrace = initial
				}
				if got != want || typ != "checkpoint."+tc.action || trace != wantTrace {
					t.Errorf("complete=%t correlation=%v type=%q trace=%q, want %v trace=%q", complete, got, typ, trace, want, wantTrace)
				}
			}
		})
	}
}
