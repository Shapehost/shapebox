package nodeclient

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func runningDeleteReceipt(command machines.Command, id string) hostruntime.DeleteReceipt {
	return hostruntime.DeleteReceipt{Version: 1, Scope: "persistent_linux_delete", OriginalOperationID: command.OperationID, CommandSHA256: command.SHA256(), DeleteOperationID: id, ProfileSHA256: strings.Repeat("c", 64), DeletedAt: time.Now().UTC(), RuntimeStopped: true, DisksRemoved: true}
}
func runningDeleteCompletion(command machines.Command, id string) machines.DeletionCompletion {
	return machines.DeletionCompletion{MachineID: command.MachineID, OperationID: id, CreateOperationID: command.OperationID, NodeID: command.NodeID, CommandSHA256: command.SHA256(), ObservedState: "deleted", ResourcesReleased: true, CompletedAt: time.Now().UTC()}
}
func runningDeleteAuthorization(command machines.Command, id string) machines.DeleteAuthorization {
	return machines.DeleteAuthorization{DeleteOperationID: id, Grant: executiongrant.Grant{Payload: executiongrant.Payload{Scope: executiongrant.DeleteScope, DeleteOperationID: id, OperationID: command.OperationID, CommandSHA256: command.SHA256(), NodeID: command.NodeID, NodeGenerationSHA256: command.NodeGeneration}}}
}
func TestRunningDeleteWaitsForDurableStopCompletion(t *testing.T) {
	for _, failure := range []string{"none", "helper", "observation", "completion", "wrong-stop-grant", "already-stopped"} {
		t.Run(failure, func(t *testing.T) {
			command := testAssignedCommand()
			stopID := strings.Repeat("d", 32)
			deleteID := strings.Repeat("e", 32)
			var stopCalls, deleteGrants, deleteCalls atomic.Int32
			var stateDir string
			checkStopDurable := func() {
				if failure == "already-stopped" {
					return
				}
				raw, e := readCommandFile(filepath.Join(stateDir, "runtime-stops", command.OperationID+".json"))
				var saved stopState
				if e != nil || json.Unmarshal(raw, &saved) != nil || saved.Completion == nil || saved.StopOperationID != stopID {
					t.Error("deletion preceded durable exact stop completion", e)
				}
			}
			open, dir := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v1/nodes/commands/next":
					json.NewEncoder(w).Encode(map[string]any{"command": nil})
				case "/v1/nodes/commands/desired":
					d := lifecycleDesired(command, "deleted")
					if failure == "already-stopped" {
						d.StopOperationID = ""
					}
					json.NewEncoder(w).Encode(d)
				case "/v1/nodes/commands/authorize-stop":
					a := stopAuthorization(command, stopID)
					if failure == "wrong-stop-grant" {
						a = stopAuthorization(command, strings.Repeat("f", 32))
					}
					json.NewEncoder(w).Encode(a)
				case "/v1/nodes/commands/observe":
					var in machines.RuntimeObservation
					if e := json.NewDecoder(r.Body).Decode(&in); e != nil {
						t.Error(e)
					}
					if failure == "observation" && in.Status.State == "stopped" {
						http.Error(w, "stop report unavailable", 503)
						return
					}
					json.NewEncoder(w).Encode(map[string]any{"receipt": reportReceipt(in, command), "replayed": false})
				case "/v1/nodes/commands/stopped":
					if failure == "completion" {
						http.Error(w, "stop completion unavailable", 503)
						return
					}
					json.NewEncoder(w).Encode(map[string]any{"receipt": stopCompletion(command, stopID), "replayed": false})
				case "/v1/nodes/commands/authorize-delete":
					checkStopDurable()
					deleteGrants.Add(1)
					json.NewEncoder(w).Encode(runningDeleteAuthorization(command, deleteID))
				case "/v1/nodes/commands/deleted":
					json.NewEncoder(w).Encode(map[string]any{"receipt": runningDeleteCompletion(command, deleteID), "replayed": false})
				default:
					t.Error(r.URL.Path)
					http.Error(w, "unexpected", 500)
				}
			}))
			stateDir = dir
			c := open()
			defer c.Close()
			seedRuntimeInbox(t, c, command)
			configureLifecycle(c, func(context.Context, string, string) (*hostruntime.PersistentStatus, error) {
				s := runtimeStatusFixture(command)
				if failure == "already-stopped" {
					s = stoppedRuntime(command)
				}
				return &s, nil
			}, func(context.Context, string, machines.Command, executiongrant.Grant) (hostruntime.PersistentStatus, error) {
				return hostruntime.PersistentStatus{}, errors.New("unexpected start")
			}, func(context.Context, string, machines.Command, executiongrant.Grant, string) (hostruntime.PersistentStatus, error) {
				stopCalls.Add(1)
				if failure == "helper" {
					return hostruntime.PersistentStatus{}, errors.New("stop failed")
				}
				return stoppedRuntime(command), nil
			})
			c.SetRuntimeDelete(func(context.Context, string, machines.Command, executiongrant.Grant, string) (hostruntime.DeleteReceipt, error) {
				checkStopDurable()
				deleteCalls.Add(1)
				return runningDeleteReceipt(command, deleteID), nil
			})
			e := c.ReconcileLifecycle(context.Background())
			if failure == "none" || failure == "already-stopped" {
				if e != nil || deleteCalls.Load() != 1 {
					t.Fatal(e, deleteCalls.Load())
				}
			} else if e == nil || deleteCalls.Load() != 0 || deleteGrants.Load() != 0 {
				t.Fatal("failed stop did not block deletion", e, deleteCalls.Load(), deleteGrants.Load())
			}
			if (failure == "already-stopped" || failure == "wrong-stop-grant") && stopCalls.Load() != 0 {
				t.Fatal("unexpected helper stop", stopCalls.Load())
			}
		})
	}
}
func TestRunningDeleteRecoversLostStopAckBeforeDeletion(t *testing.T) {
	command := testAssignedCommand()
	stopID := strings.Repeat("d", 32)
	deleteID := strings.Repeat("e", 32)
	var stopCalls, completionCalls, deleteCalls atomic.Int32
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/nodes/commands/next":
			json.NewEncoder(w).Encode(map[string]any{"command": nil})
		case "/v1/nodes/commands/desired":
			json.NewEncoder(w).Encode(lifecycleDesired(command, "deleted"))
		case "/v1/nodes/commands/authorize-stop":
			json.NewEncoder(w).Encode(stopAuthorization(command, stopID))
		case "/v1/nodes/commands/observe":
			acceptRuntimeReport(t, w, r, command)
		case "/v1/nodes/commands/stopped":
			if completionCalls.Add(1) == 1 {
				http.Error(w, "lost stop completion reply", 503)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"receipt": stopCompletion(command, stopID), "replayed": true})
		case "/v1/nodes/commands/authorize-delete":
			if completionCalls.Load() != 2 {
				t.Error("deletion before recovered stop ACK")
			}
			json.NewEncoder(w).Encode(runningDeleteAuthorization(command, deleteID))
		case "/v1/nodes/commands/deleted":
			json.NewEncoder(w).Encode(map[string]any{"receipt": runningDeleteCompletion(command, deleteID), "replayed": false})
		default:
			t.Error(r.URL.Path)
			http.Error(w, "unexpected", 500)
		}
	}))
	attach := func(c *Client, restarted bool) {
		configureLifecycle(c, func(context.Context, string, string) (*hostruntime.PersistentStatus, error) {
			if restarted {
				t.Error("terminal stop recovery consulted helper")
				return nil, errors.New("helper lookup unavailable")
			}
			s := runtimeStatusFixture(command)
			return &s, nil
		}, func(context.Context, string, machines.Command, executiongrant.Grant) (hostruntime.PersistentStatus, error) {
			return hostruntime.PersistentStatus{}, errors.New("unexpected start")
		}, func(context.Context, string, machines.Command, executiongrant.Grant, string) (hostruntime.PersistentStatus, error) {
			stopCalls.Add(1)
			return stoppedRuntime(command), nil
		})
		c.SetRuntimeDelete(func(context.Context, string, machines.Command, executiongrant.Grant, string) (hostruntime.DeleteReceipt, error) {
			deleteCalls.Add(1)
			return runningDeleteReceipt(command, deleteID), nil
		})
	}
	c := open()
	seedRuntimeInbox(t, c, command)
	attach(c, false)
	if e := c.ReconcileLifecycle(context.Background()); e == nil || deleteCalls.Load() != 0 {
		t.Fatal(e, deleteCalls.Load())
	}
	c.Close()
	c = open()
	defer c.Close()
	attach(c, true)
	if e := c.ReconcileLifecycle(context.Background()); e != nil {
		t.Fatal(e)
	}
	if stopCalls.Load() != 1 || completionCalls.Load() != 2 || deleteCalls.Load() != 1 {
		t.Fatal(stopCalls.Load(), completionCalls.Load(), deleteCalls.Load())
	}
}
func TestDeletionOutboxReplayNeverRequiresAnotherStop(t *testing.T) {
	for _, completed := range []bool{false, true} {
		t.Run(map[bool]string{false: "receipt-pending-ACK", true: "completed"}[completed], func(t *testing.T) {
			command := testAssignedCommand()
			deleteID := strings.Repeat("e", 32)
			open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v1/nodes/commands/next":
					json.NewEncoder(w).Encode(map[string]any{"command": nil})
				case "/v1/nodes/commands/desired":
					json.NewEncoder(w).Encode(lifecycleDesired(command, "deleted"))
				case "/v1/nodes/commands/deleted":
					json.NewEncoder(w).Encode(map[string]any{"receipt": runningDeleteCompletion(command, deleteID), "replayed": true})
				default:
					t.Error("deletion replay requested helper authority", r.URL.Path)
					http.Error(w, "unexpected", 500)
				}
			}))
			c := open()
			defer c.Close()
			seedRuntimeInbox(t, c, command)
			receipt := runningDeleteReceipt(command, deleteID)
			d := deletionState{Version: 1, OperationID: command.OperationID, CommandSHA256: command.SHA256(), DeleteOperationID: deleteID, Receipt: &receipt}
			if completed {
				result := runningDeleteCompletion(command, deleteID)
				d.Completion = &result
			}
			if e := c.saveDeletion(d); e != nil {
				t.Fatal(e)
			}
			// A stale stop intent must not force a helper call after disks are removed.
			if e := c.saveStop(stopState{Version: 1, OperationID: command.OperationID, CommandSHA256: command.SHA256(), StopOperationID: strings.Repeat("d", 32)}); e != nil {
				t.Fatal(e)
			}
			configureLifecycle(c, func(context.Context, string, string) (*hostruntime.PersistentStatus, error) {
				t.Error("deleted runtime looked up")
				return nil, errors.New("unavailable")
			}, func(context.Context, string, machines.Command, executiongrant.Grant) (hostruntime.PersistentStatus, error) {
				t.Error("unexpected start")
				return hostruntime.PersistentStatus{}, errors.New("unavailable")
			}, func(context.Context, string, machines.Command, executiongrant.Grant, string) (hostruntime.PersistentStatus, error) {
				t.Error("deleted runtime stopped again")
				return hostruntime.PersistentStatus{}, errors.New("unavailable")
			})
			if e := c.ReconcileLifecycle(context.Background()); e != nil {
				t.Fatal(e)
			}
		})
	}
}
func TestSupersededDesiredDoesNotStopOrDeleteHistoricalRuntime(t *testing.T) {
	command := testAssignedCommand()
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/nodes/commands/desired" {
			t.Error(r.URL.Path)
			http.Error(w, "unexpected", 500)
			return
		}
		json.NewEncoder(w).Encode(lifecycleDesired(command, "superseded"))
	}))
	c := open()
	defer c.Close()
	seedRuntimeInbox(t, c, command)
	if e := c.reconcileAssignment(context.Background(), command); e != nil {
		t.Fatal(e)
	}
}
