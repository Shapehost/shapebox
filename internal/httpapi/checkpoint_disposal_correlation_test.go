package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/telemetry"
)

func TestCheckpointDisposalAdmissionCorrelation(t *testing.T) {
	id := func(s string) string { return strings.Repeat(s, 32) }
	retire := machines.CheckpointOperation{
		ID: id("a"), MachineID: "machine", NodeID: "node",
		ResumeCommand:           &machines.Command{OperationID: id("b")},
		ResumeRetirementCommand: &hostruntime.CheckpointResumeRetirementCommand{OperationID: id("1")},
	}
	dispose := machines.ResumeDisposalOperation{
		OperationID: id("2"), CheckpointID: retire.ID,
		RetirementOperationID: id("1"), ResumeOperationID: id("b"),
	}
	source := &dispose.Command.Retirement.Command.Resume.Manifest.Source
	source.MachineID, source.NodeID = retire.MachineID, retire.NodeID
	residue := machines.SuspendResidueDisposalOperation{
		OperationID: id("3"), CheckpointID: id("c"), MachineID: retire.MachineID, NodeID: retire.NodeID,
	}
	for _, tc := range []struct {
		action, operation, field string
		write                    func(http.ResponseWriter, *http.Request, bool)
	}{
		{"machine.checkpoint.resume-retire", id("1"), "checkpoint", func(w http.ResponseWriter, r *http.Request, replay bool) {
			writeResumeRetirementAdmission(w, r, &retire, replay)
		}},
		{"machine.checkpoint.resume-retire", "", "checkpoint", func(w http.ResponseWriter, r *http.Request, replay bool) {
			// A missing retirement must not fall back to the resume or checkpoint ID.
			incomplete := retire
			incomplete.ResumeRetirementCommand = nil
			writeResumeRetirementAdmission(w, r, &incomplete, replay)
		}},
		{"machine.checkpoint.resume-dispose", id("2"), "disposal", func(w http.ResponseWriter, r *http.Request, replay bool) {
			writeResumeDisposalAdmission(w, r, &dispose, replay)
		}},
		{"machine.checkpoint.suspend-residue-dispose", id("3"), "disposal", func(w http.ResponseWriter, r *http.Request, replay bool) {
			writeSuspendResidueDisposalAdmission(w, r, &residue, replay)
		}},
	} {
		t.Run(tc.action, func(t *testing.T) {
			for _, replay := range []bool{false, true} {
				wantTrace := tc.operation
				next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if wantTrace == "" {
						wantTrace = telemetry.SpanFrom(r.Context()).Trace
					}
					tc.write(w, r, replay)
				})
				r := httptest.NewRequest(http.MethodPost, "/", nil)
				r.Header.Set(telemetry.OperationHeader, id("d"))
				w := httptest.NewRecorder()
				var got telemetry.Correlation
				var action, trace string
				telemetry.Middleware(next, nil, func(r *http.Request, req *telemetry.Request, _ int, _ time.Duration) {
					got, action = req.Snapshot()
					trace = telemetry.SpanFrom(r.Context()).Trace
				}).ServeHTTP(w, r)
				want := telemetry.Correlation{Operation: tc.operation, Machine: retire.MachineID, Node: retire.NodeID}
				if got != want || action != tc.action || trace != wantTrace {
					t.Fatalf("replay=%t correlation=%v action=%q trace=%q, want %v", replay, got, action, trace, want)
				}
				var body map[string]json.RawMessage
				if w.Code != http.StatusAccepted || json.Unmarshal(w.Body.Bytes(), &body) != nil || len(body[tc.field]) == 0 || string(body["replayed"]) != strconv.FormatBool(replay) {
					t.Fatalf("invalid admission response for replay=%t", replay)
				}
			}
		})
	}
}
