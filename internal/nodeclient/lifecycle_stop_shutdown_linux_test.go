//go:build linux

package nodeclient

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestprotocol"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
)

func observedShutdown(t *testing.T, command machines.Command, stopID string) hostruntime.PersistentStatus {
	t.Helper()
	status := stoppedRuntime(command)
	q := guestprotocol.ShutdownRequest{
		Version: 1, StopOperationID: stopID, StartOperationID: command.OperationID, StartCommandSHA256: command.SHA256(),
		GuestBootID: status.GuestBootID, AgentEpoch: strings.Repeat("a", 32),
	}
	exit := 0
	status.Shutdown = &hostruntime.ShutdownEvidence{
		Version: 1, StopOperationID: q.StopOperationID, StartOperationID: q.StartOperationID, StartCommandSHA256: q.StartCommandSHA256,
		GuestBootID: q.GuestBootID, AgentEpoch: q.AgentEpoch, RequestSHA256: q.SHA256(), GuestAccepted: true, GuestDrained: true,
		GuestSynced: true, ProcessExited: true, ExitCode: &exit, Outcome: "guest_shutdown_observed",
	}
	if !status.ValidObservation() {
		t.Fatal("invalid shutdown fixture")
	}
	return status
}

// A structurally valid terminal for this same start can still refer to a
// different stop. Reject it before reporting, completing or returning it.
func TestAuthorizedStopRejectsOtherShutdown(t *testing.T) {
	for _, phase := range []string{"helper", "pending", "completed"} {
		t.Run(phase, func(t *testing.T) {
			command := testAssignedCommand()
			stopID := strings.Repeat("d", 32)
			other := observedShutdown(t, command, strings.Repeat("e", 32))
			var auth atomic.Int32
			open, dir := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if phase != "helper" || r.URL.Path != "/v1/nodes/commands/authorize-stop" {
					t.Error("foreign shutdown reached control plane", r.URL.Path)
					http.Error(w, "unexpected", 500)
					return
				}
				auth.Add(1)
				json.NewEncoder(w).Encode(stopAuthorization(command, stopID))
			}))
			c := open()
			seedRuntimeInbox(t, c, command)
			path := filepath.Join(dir, "runtime-stops", command.OperationID+".json")
			var before []byte
			if phase != "helper" {
				s := stopState{Version: 1, OperationID: command.OperationID, CommandSHA256: command.SHA256(), StopOperationID: stopID, Status: &other}
				if phase == "completed" {
					receipt := stopCompletion(command, stopID)
					s.Completion = &receipt
				}
				if err := c.saveStop(s); err != nil {
					t.Fatal(err)
				}
				var err error
				before, err = os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				c.Close()
				c = open()
			}
			defer c.Close()
			calls := 0
			c.cfg.HelperSocket = "/fake/helper.sock"
			c.SetRuntimeAuthorizedStop(func(context.Context, string, machines.Command, executiongrant.Grant, string) (hostruntime.PersistentStatus, error) {
				calls++
				return other, nil
			})
			if got, err := c.StopRuntime(t.Context(), command.OperationID); err == nil || got.State != "" {
				t.Fatal("foreign shutdown accepted", got.State, err)
			}
			if phase == "helper" {
				s, exists, err := c.readStop(command)
				if err != nil || !exists || s.StopOperationID != stopID || s.Status != nil || s.Completion != nil || calls != 1 || auth.Load() != 1 {
					t.Fatal("expected only the original pending stop", err, calls, auth.Load())
				}
			} else {
				after, err := os.ReadFile(path)
				if err != nil || !bytes.Equal(before, after) || calls != 0 || auth.Load() != 0 {
					t.Fatal("replayed or rewrote conflicting stop", err, calls, auth.Load())
				}
			}
		})
	}
}

func TestAuthorizedStopReplaysExactShutdownAfterLostCompletion(t *testing.T) {
	command := testAssignedCommand()
	stopID := strings.Repeat("d", 32)
	want := observedShutdown(t, command, stopID)
	receipt := stopCompletion(command, stopID)
	var authorizations, reports, completions atomic.Int32
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/nodes/commands/authorize-stop":
			authorizations.Add(1)
			json.NewEncoder(w).Encode(stopAuthorization(command, stopID))
		case "/v1/nodes/commands/observe":
			var in machines.RuntimeObservation
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil || !reflect.DeepEqual(in.Status, want) {
				t.Error("observed status changed", err)
			}
			reports.Add(1)
			json.NewEncoder(w).Encode(map[string]any{"receipt": reportReceipt(in, command), "replayed": false})
		case "/v1/nodes/commands/stopped":
			var in machines.StopResult
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.StopOperationID != stopID || in.CommandSHA256 != command.SHA256() || !reflect.DeepEqual(in.Status, want) || reports.Load() != 1 {
				t.Error("completion differs from observation", err)
			}
			if completions.Add(1) == 1 {
				http.Error(w, "lost reply", 500)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"receipt": receipt, "replayed": true})
		default:
			t.Error("unexpected request", r.URL.Path)
			http.Error(w, "unexpected", 500)
		}
	}))
	calls := 0
	for attempt := 0; attempt < 3; attempt++ {
		c := open()
		if attempt == 0 {
			seedRuntimeInbox(t, c, command)
		}
		c.cfg.HelperSocket = "/fake/helper.sock"
		c.SetRuntimeAuthorizedStop(func(context.Context, string, machines.Command, executiongrant.Grant, string) (hostruntime.PersistentStatus, error) {
			calls++
			return want, nil
		})
		got, err := c.StopRuntime(t.Context(), command.OperationID)
		s, exists, readErr := c.readStop(command)
		c.Close()
		if (err != nil) != (attempt == 0) || !reflect.DeepEqual(got, want) || readErr != nil || !exists || !reflect.DeepEqual(s.Status, &want) {
			t.Fatal("shutdown changed across restart", attempt, err, readErr)
		}
		if attempt == 0 && s.Completion != nil || attempt > 0 && !reflect.DeepEqual(s.Completion, &receipt) {
			t.Fatal("incorrect completion after restart", attempt)
		}
	}
	if calls != 1 || authorizations.Load() != 1 || reports.Load() != 1 || completions.Load() != 2 {
		t.Fatal(calls, authorizations.Load(), reports.Load(), completions.Load())
	}
}

// The observation can commit while both local outboxes still lack receipts.
// Let reconciliation recover its ACK, then restart again before completion.
func TestAuthorizedStopLostObservationAcrossRestarts(t *testing.T) {
	command := testAssignedCommand()
	stopID := strings.Repeat("d", 32)
	want := observedShutdown(t, command, stopID)
	completion := stopCompletion(command, stopID)
	var applied atomic.Pointer[runtimeReportState]
	var auth, reports, completions atomic.Int32
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/nodes/commands/authorize-stop":
			auth.Add(1)
			json.NewEncoder(w).Encode(stopAuthorization(command, stopID))
		case "/v1/nodes/commands/observe":
			var in machines.RuntimeObservation
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil || !reflect.DeepEqual(in.Status, want) {
				t.Error("unexpected observation", err)
			}
			reports.Add(1)
			receipt := reportReceipt(in, command)
			if applied.CompareAndSwap(nil, &runtimeReportState{Version: 1, Report: in, Receipt: &receipt}) {
				http.Error(w, "lost observation reply", 500)
				return
			}
			if !reflect.DeepEqual(in, applied.Load().Report) {
				t.Error("observation changed on replay")
			}
			json.NewEncoder(w).Encode(map[string]any{"receipt": applied.Load().Receipt, "replayed": true})
		case "/v1/nodes/commands/stopped":
			var in machines.StopResult
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil || reports.Load() != 2 || in.StopOperationID != stopID || in.CommandSHA256 != command.SHA256() || !reflect.DeepEqual(in.Status, want) {
				t.Error("premature or changed completion", err)
			}
			completions.Add(1)
			json.NewEncoder(w).Encode(map[string]any{"receipt": completion})
		default:
			t.Error("unexpected request", r.URL.Path)
			http.Error(w, "unexpected", 500)
		}
	}))
	calls := 0
	for phase := range 4 {
		c := open()
		if phase == 0 {
			seedRuntimeInbox(t, c, command)
		}
		configureLifecycle(c, func(context.Context, string, string) (*hostruntime.PersistentStatus, error) { return nil, nil }, nil, func(context.Context, string, machines.Command, executiongrant.Grant, string) (hostruntime.PersistentStatus, error) {
			calls++
			return want, nil
		})
		var err error
		if phase == 1 {
			err = c.ReconcileRuntimes(t.Context())
		} else {
			var got hostruntime.PersistentStatus
			got, err = c.StopRuntime(t.Context(), command.OperationID)
			if !reflect.DeepEqual(got, want) {
				t.Error("shutdown changed", phase)
			}
		}
		state, exists, stopErr := c.readStop(command)
		records, reportErr := c.readRuntimeReports(map[string]machines.Command{command.OperationID: command})
		c.Close()
		if (err != nil) != (phase == 0) || stopErr != nil || reportErr != nil || !exists || !reflect.DeepEqual(state.Status, &want) || applied.Load() == nil {
			t.Fatal("invalid outboxes", phase, err, stopErr, reportErr)
		}
		expected := *applied.Load()
		if phase == 0 {
			expected.Receipt = nil
		}
		if !reflect.DeepEqual(records[command.OperationID], expected) {
			t.Fatal("unexpected saved observation", phase)
		}
		if phase < 2 && (state.Completion != nil || completions.Load() != 0) || phase >= 2 && !reflect.DeepEqual(state.Completion, &completion) {
			t.Fatal("unexpected saved completion", phase)
		}
	}
	if calls != 1 || auth.Load() != 1 || reports.Load() != 2 || completions.Load() != 1 {
		t.Fatal(calls, auth.Load(), reports.Load(), completions.Load())
	}
}
