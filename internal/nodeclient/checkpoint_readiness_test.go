package nodeclient

import (
	"context"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
)

func TestCheckpointRuntimeObservationBinding(t *testing.T) {
	ordinary, resumed := checkpointLifecycleFixture(t)
	transition, transitioned := transitionNodeCommand(t)
	for _, tc := range []struct {
		name    string
		command machines.Command
		status  hostruntime.PersistentStatus
		issued  time.Time
	}{
		{"ordinary", ordinary, resumed.Status, resumed.Command.IssuedAt},
		{"transition", transition, transitioned.Status, transitioned.Command.IssuedAt},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.URL.Path != "/v1/nodes/commands/observe" {
					t.Error("unexpected request", r.URL.Path)
				}
				acceptRuntimeReport(t, w, r, tc.command)
			}))
			c := open()
			defer c.Close()
			seedRuntimeInbox(t, c, tc.command)
			changed := tc.status
			changed.GuestBootID = "abcdefff-1111-2222-3333-444455556666"
			changed.Evidence.GuestBootID = changed.GuestBootID
			wrongProfile := tc.status
			wrongProfile.ProfileSHA256 = strings.Repeat("9", 64)
			stale := tc.status
			stale.StartedAt = tc.issued.Add(-time.Nanosecond)
			stoppedAt := tc.status.StartedAt.Add(time.Second)
			stopped := changed
			stopped.State, stopped.StoppedAt, stopped.Evidence.CleanupVerified = "stopped", &stoppedAt, true
			proof := stopState{Version: 1, OperationID: tc.command.OperationID, CommandSHA256: tc.command.SHA256(), StopOperationID: strings.Repeat("d", 32), Status: &stopped}
			if validStopState(proof, tc.command) {
				t.Fatal("foreign guest accepted as stop proof")
			}
			exact := tc.status
			exact.State, exact.StoppedAt, exact.Evidence.CleanupVerified = "stopped", &stoppedAt, true
			proof.Status = &exact
			if !validStopState(proof, tc.command) {
				t.Fatal("matching checkpoint stop refused")
			}
			for name, status := range map[string]hostruntime.PersistentStatus{
				"guest reboot": changed, "wrong profile": wrongProfile,
				"pre-resume startup": stale, "foreign stopped guest": stopped,
			} {
				if !status.ValidObservation() {
					t.Fatal(name, "must be independently valid")
				}
				if err := c.reportRuntime(t.Context(), status, tc.command); err == nil {
					t.Error(name, "accepted as resumed runtime")
				}
			}
			// A failed start cannot identify a successfully resumed guest.
			stopped.GuestBootID = ""
			stopped.Evidence = hostruntime.Evidence{CleanupVerified: true}
			if !stopped.ValidObservation() || c.reportRuntime(t.Context(), stopped, tc.command) == nil {
				t.Fatal("accepted bootless cleanup for a warm resume")
			}
			commands := map[string]machines.Command{tc.command.OperationID: tc.command}
			if records, err := c.readRuntimeReports(commands); err != nil || len(records) != 0 || calls.Load() != 0 {
				t.Fatal("invalid resume observation entered outbox or reached control plane", err, calls.Load())
			}
			if err := c.reportRuntime(t.Context(), tc.status, tc.command); err != nil || calls.Load() != 1 {
				t.Fatal("matching readiness observation refused", err)
			}
			// A pending observation from a previous agent must pass the same
			// check before replay. Do not silently drop it on refusal.
			pending := runtimeReportState{Version: 1, Report: machines.RuntimeObservation{
				ReportKey: strings.Repeat("4", 32), OperationID: tc.command.OperationID, CommandSHA256: tc.command.SHA256(),
				ObservedAt: time.Now().UTC(), Status: changed,
			}}
			if err := c.saveRuntimeReport(pending); err != nil {
				t.Fatal(err)
			}
			c.Close()
			c = open()
			defer c.Close()
			c.cfg.HelperSocket = "/fixture"
			c.SetRuntimeLookup(func(context.Context, string, string) (*hostruntime.PersistentStatus, error) {
				return nil, nil
			})
			if err := c.ReconcileRuntimes(t.Context()); err == nil || calls.Load() != 1 {
				t.Fatal("replayed a different guest boot", err)
			}
			records, err := c.readRuntimeReports(commands)
			if err != nil || len(records) != 1 || !sameCheckpointJSON(records[tc.command.OperationID], pending) {
				t.Fatal("pending evidence changed", err)
			}
		})
	}
}

func TestCheckpointRuntimeObservationBindingRetryStopped(t *testing.T) {
	command, result := checkpointLifecycleFixture(t)
	status := result.Status
	stoppedAt := status.StartedAt.Add(time.Nanosecond)
	status.State, status.StoppedAt, status.Evidence.CleanupVerified = "stopped", &stoppedAt, true
	var calls atomic.Int32
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			http.Error(w, "resume incomplete", http.StatusConflict)
			return
		}
		acceptRuntimeReport(t, w, r, command)
	}))
	c := open()
	seedRuntimeInbox(t, c, command)
	if err := c.reportRuntime(t.Context(), status, command); err == nil {
		t.Fatal("expected conflict before completion")
	}
	commands := map[string]machines.Command{command.OperationID: command}
	records, err := c.readRuntimeReports(commands)
	pending := records[command.OperationID]
	if err != nil || pending.Receipt != nil || !sameCheckpointJSON(pending.Report.Status, status) || calls.Load() != 1 {
		t.Fatal("missing pending stopped report", err)
	}
	c.Close()
	c = open()
	defer c.Close()
	c.cfg.HelperSocket = "/fixture"
	c.SetRuntimeLookup(func(context.Context, string, string) (*hostruntime.PersistentStatus, error) { return &status, nil })
	for range 2 {
		if err := c.ReconcileRuntimes(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	records, err = c.readRuntimeReports(commands)
	saved := records[command.OperationID]
	if err != nil || saved.Receipt == nil || !saved.Receipt.Applied || saved.Receipt.ObservedState != "stopped" || !sameCheckpointJSON(saved.Report, pending.Report) || calls.Load() != 2 {
		t.Fatal("stopped observation was lost, changed or duplicated", err, calls.Load())
	}
}
