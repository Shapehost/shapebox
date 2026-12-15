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
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
)

// Either outbox can survive a restart. An old pending report must not
// install a different terminal before the exact stop can be completed.
func TestRuntimeReportStopBinding(t *testing.T) {
	for _, path := range []string{"stop", "drain", "lookup"} {
		for _, mismatch := range []string{"foreign stop", "different timestamp", "missing shutdown", "intent only"} {
			if path == "stop" && mismatch == "intent only" {
				// StopRuntime would need to call the helper first.
				continue
			}
			t.Run(path+"/"+mismatch, func(t *testing.T) {
				command := testAssignedCommand()
				stopID := strings.Repeat("d", 32)
				exact := observedShutdown(t, command, stopID)
				state := stopState{Version: 1, OperationID: command.OperationID, CommandSHA256: command.SHA256(), StopOperationID: stopID, Status: &exact}
				other := exact
				switch mismatch {
				case "intent only":
					state.Status = nil
					fallthrough
				case "foreign stop":
					other.Shutdown = observedShutdown(t, command, strings.Repeat("e", 32)).Shutdown
				case "different timestamp":
					at := exact.StoppedAt.Add(-time.Nanosecond)
					other.StoppedAt = &at
				case "missing shutdown":
					other.Shutdown = nil
				}
				if !other.ValidObservation() || !validStopState(state, command) {
					t.Fatal("invalid fixture")
				}
				var posts atomic.Int32
				open, dir := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					posts.Add(1)
					http.Error(w, "unexpected", 500)
				}))
				c := open()
				seedRuntimeInbox(t, c, command)
				if err := c.saveStop(state); err != nil {
					t.Fatal(err)
				}
				reportPath := filepath.Join(dir, "runtime-reports", command.OperationID+".json")
				var before []byte
				if path != "lookup" {
					r := sec90RuntimeReport(command)
					r.Report.Status = other
					if err := c.saveRuntimeReport(r); err != nil {
						t.Fatal(err)
					}
					var err error
					before, err = os.ReadFile(reportPath)
					if err != nil {
						t.Fatal(err)
					}
				}
				c.Close()
				c = open()
				defer c.Close()
				configureLifecycle(c, func(context.Context, string, string) (*hostruntime.PersistentStatus, error) {
					if path == "lookup" {
						return &other, nil
					}
					return nil, nil
				}, nil, func(context.Context, string, machines.Command, executiongrant.Grant, string) (hostruntime.PersistentStatus, error) {
					t.Fatal("unexpected helper stop")
					return hostruntime.PersistentStatus{}, nil
				})
				var err error
				if path == "stop" {
					_, err = c.StopRuntime(t.Context(), command.OperationID)
				} else {
					err = c.ReconcileRuntimes(t.Context())
				}
				if err == nil || posts.Load() != 0 {
					t.Fatal("conflicting observation reached control plane", posts.Load(), err)
				}
				after, err := os.ReadFile(reportPath)
				if path == "lookup" {
					if !os.IsNotExist(err) {
						t.Fatal("conflicting lookup persisted", err)
					}
				} else if err != nil || !bytes.Equal(before, after) {
					t.Fatal("conflicting report rewritten", err)
				}
				if got, exists, err := c.readStop(command); err != nil || !exists || !reflect.DeepEqual(got, state) {
					t.Fatal("changed stop evidence", err)
				}
			})
		}
	}
}

// A queued running observation predates the stop and still needs delivery.
// Older terminals with no shutdown extension must also remain replayable.
func TestRuntimeReportStopBindingCompatible(t *testing.T) {
	for _, kind := range []string{"running", "historical", "exact", "no intent"} {
		t.Run(kind, func(t *testing.T) {
			command := testAssignedCommand()
			stopID := strings.Repeat("d", 32)
			exact := observedShutdown(t, command, stopID)
			if kind == "historical" {
				exact.Shutdown = nil
			}
			r := sec90RuntimeReport(command)
			r.Report.Status = exact
			if kind == "running" {
				r.Report.Status = runtimeStatusFixture(command)
				r.Report.Status.StartedAt = exact.StartedAt
			}
			var reports atomic.Int32
			open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				var in machines.RuntimeObservation
				if req.URL.Path != "/v1/nodes/commands/observe" || json.NewDecoder(req.Body).Decode(&in) != nil || !reflect.DeepEqual(in, r.Report) {
					t.Error("changed pending observation")
				}
				reports.Add(1)
				json.NewEncoder(w).Encode(map[string]any{"receipt": reportReceipt(in, command)})
			}))
			c := open()
			seedRuntimeInbox(t, c, command)
			if kind != "no intent" {
				if err := c.saveStop(stopState{Version: 1, OperationID: command.OperationID, CommandSHA256: command.SHA256(), StopOperationID: stopID, Status: &exact}); err != nil {
					t.Fatal(err)
				}
			}
			if err := c.saveRuntimeReport(r); err != nil {
				t.Fatal(err)
			}
			c.Close()
			c = open()
			defer c.Close()
			configureLifecycle(c, func(context.Context, string, string) (*hostruntime.PersistentStatus, error) { return nil, nil }, nil, nil)
			for range 2 {
				if err := c.ReconcileRuntimes(t.Context()); err != nil {
					t.Fatal(err)
				}
			}
			if reports.Load() != 1 {
				t.Fatal("expected one report", reports.Load())
			}
		})
	}
}
