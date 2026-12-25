package nodeclient

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func lifecycleDesired(c machines.Command, state string) machines.DesiredState {
	return machines.DesiredState{OperationID: c.OperationID, CommandSHA256: c.SHA256(), MachineID: c.MachineID, AssignmentID: c.AssignmentID, NodeID: c.NodeID, DesiredState: state, DesiredRevision: 0, StopOperationID: strings.Repeat("d", 32), DeleteOperationID: strings.Repeat("e", 32)}
}
func stoppedRuntime(c machines.Command) hostruntime.PersistentStatus {
	s := runtimeStatusFixture(c)
	now := time.Now().UTC()
	s.State = "stopped"
	s.StoppedAt = &now
	s.Evidence.CleanupVerified = true
	return s
}
func stopCompletion(c machines.Command, id string) machines.StopCompletion {
	return machines.StopCompletion{MachineID: c.MachineID, OperationID: id, CreateOperationID: c.OperationID, NodeID: c.NodeID, CommandSHA256: c.SHA256(), ObservedState: "stopped", ReservationsHeld: true, CompletedAt: time.Now().UTC()}
}
func configureLifecycle(c *Client, lookup RuntimeLookup, start RuntimeStart, stop RuntimeAuthorizedStop) {
	c.cfg.HelperSocket = "/fake/helper.sock"
	c.SetRuntimeLookup(lookup)
	c.SetRuntimeHelpers(start, nil, nil)
	c.SetRuntimeAuthorizedStop(stop)
	c.SetRuntimeDelete(func(context.Context, string, machines.Command, executiongrant.Grant, string) (hostruntime.DeleteReceipt, error) {
		return hostruntime.DeleteReceipt{}, errors.New("unexpected delete")
	})
}
func TestLifecycleReceivesStartsAndNeverResurrectsTerminal(t *testing.T) {
	command := testAssignedCommand()
	var mu sync.Mutex
	received := false
	starts := 0
	var actual *hostruntime.PersistentStatus
	fenced := false
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/v1/nodes/commands/next":
			if received {
				json.NewEncoder(w).Encode(map[string]any{"command": nil})
			} else {
				json.NewEncoder(w).Encode(map[string]any{"command": command})
			}
		case "/v1/nodes/commands/ack":
			received = true
			json.NewEncoder(w).Encode(machines.CommandReceipt{OperationID: command.OperationID, AssignmentID: command.AssignmentID, NodeID: command.NodeID, CommandSHA256: command.SHA256(), ReceivedAt: time.Now().UTC(), Scope: "assignment_received"})
		case "/v1/nodes/commands/desired":
			json.NewEncoder(w).Encode(lifecycleDesired(command, "running"))
		case "/v1/nodes/commands/authorize-start":
			if fenced {
				http.Error(w, "desired state changed", 409)
			} else {
				json.NewEncoder(w).Encode(executiongrant.Grant{})
			}
		case "/v1/nodes/commands/observe":
			acceptRuntimeReport(t, w, r, command)
		default:
			t.Error(r.URL.Path)
			http.Error(w, "unexpected", 500)
		}
	}))
	c := open()
	defer c.Close()
	configureLifecycle(c, func(context.Context, string, string) (*hostruntime.PersistentStatus, error) {
		mu.Lock()
		defer mu.Unlock()
		return actual, nil
	}, func(context.Context, string, machines.Command, executiongrant.Grant) (hostruntime.PersistentStatus, error) {
		mu.Lock()
		defer mu.Unlock()
		starts++
		s := runtimeStatusFixture(command)
		actual = &s
		return s, nil
	}, func(context.Context, string, machines.Command, executiongrant.Grant, string) (hostruntime.PersistentStatus, error) {
		return hostruntime.PersistentStatus{}, errors.New("unexpected stop")
	})
	// A fresh authorization refusal fences stale desired-running poll results.
	mu.Lock()
	fenced = true
	mu.Unlock()
	if e := c.ReconcileLifecycle(context.Background()); e == nil {
		t.Fatal("expected fresh-authority refusal")
	}
	mu.Lock()
	if starts != 0 {
		t.Fatal(starts)
	}
	fenced = false
	mu.Unlock()
	if e := c.ReconcileLifecycle(context.Background()); e != nil {
		t.Fatal(e)
	}
	mu.Lock()
	if starts != 1 {
		t.Fatal(starts)
	}
	terminal := stoppedRuntime(command)
	actual = &terminal
	mu.Unlock()
	if e := c.ReconcileLifecycle(context.Background()); e != nil {
		t.Fatal(e)
	}
	mu.Lock()
	defer mu.Unlock()
	if starts != 1 {
		t.Fatal("terminal runtime relaunched", starts)
	}
}
func TestLifecycleAssignmentFailureDoesNotStarveStop(t *testing.T) {
	first := testAssignedCommand()
	second := first
	second.OperationID = strings.Repeat("9", 32)
	second.MachineID = strings.Repeat("8", 32)
	second.AssignmentID = strings.Repeat("7", 32)
	var mu sync.Mutex
	stops := 0
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/nodes/commands/next":
			json.NewEncoder(w).Encode(map[string]any{"command": nil})
		case "/v1/nodes/commands/desired":
			var in map[string]string
			json.NewDecoder(r.Body).Decode(&in)
			c := first
			state := "running"
			if in["operation_id"] == second.OperationID {
				c = second
				state = "stopped"
			}
			json.NewEncoder(w).Encode(lifecycleDesired(c, state))
		case "/v1/nodes/commands/authorize-stop":
			json.NewEncoder(w).Encode(stopAuthorization(second, strings.Repeat("d", 32)))
		case "/v1/nodes/commands/observe":
			acceptRuntimeReport(t, w, r, second)
		case "/v1/nodes/commands/stopped":
			json.NewEncoder(w).Encode(map[string]any{"receipt": stopCompletion(second, strings.Repeat("d", 32)), "replayed": false})
		default:
			t.Error(r.URL.Path)
			http.Error(w, "unexpected", 500)
		}
	}))
	c := open()
	defer c.Close()
	seedRuntimeInbox(t, c, first)
	seedRuntimeInbox(t, c, second)
	configureLifecycle(c, func(_ context.Context, _ string, id string) (*hostruntime.PersistentStatus, error) {
		if id == first.OperationID {
			return nil, errors.New("owned runtime requires recovery")
		}
		s := runtimeStatusFixture(second)
		return &s, nil
	}, func(context.Context, string, machines.Command, executiongrant.Grant) (hostruntime.PersistentStatus, error) {
		return hostruntime.PersistentStatus{}, errors.New("unexpected start")
	}, func(_ context.Context, _ string, command machines.Command, _ executiongrant.Grant, _ string) (hostruntime.PersistentStatus, error) {
		mu.Lock()
		stops++
		mu.Unlock()
		return stoppedRuntime(command), nil
	})
	if e := c.ReconcileLifecycle(context.Background()); e == nil {
		t.Fatal("first assignment failure hidden")
	}
	mu.Lock()
	defer mu.Unlock()
	if stops != 1 {
		t.Fatal("cleanup starved", stops)
	}
}
func TestAuthorizedStopRecoversLostCompletionReply(t *testing.T) {
	command := testAssignedCommand()
	var mu sync.Mutex
	helperCalls, completionCalls := 0, 0
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/nodes/commands/authorize-stop":
			json.NewEncoder(w).Encode(stopAuthorization(command, strings.Repeat("d", 32)))
		case "/v1/nodes/commands/observe":
			acceptRuntimeReport(t, w, r, command)
		case "/v1/nodes/commands/stopped":
			mu.Lock()
			completionCalls++
			calls := completionCalls
			mu.Unlock()
			if calls == 1 {
				http.Error(w, "lost completion reply", 500)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"receipt": stopCompletion(command, strings.Repeat("d", 32)), "replayed": true})
		default:
			t.Error(r.URL.Path)
			http.Error(w, "unexpected", 500)
		}
	}))
	attach := func(c *Client) {
		c.cfg.HelperSocket = "/fake/helper.sock"
		c.SetRuntimeAuthorizedStop(func(context.Context, string, machines.Command, executiongrant.Grant, string) (hostruntime.PersistentStatus, error) {
			mu.Lock()
			helperCalls++
			mu.Unlock()
			return stoppedRuntime(command), nil
		})
	}
	c := open()
	seedRuntimeInbox(t, c, command)
	attach(c)
	if _, e := c.StopRuntime(context.Background(), command.OperationID); e == nil {
		t.Fatal("lost reply accepted")
	}
	c.Close()
	c = open()
	defer c.Close()
	attach(c)
	if _, e := c.StopRuntime(context.Background(), command.OperationID); e != nil {
		t.Fatal(e)
	}
	if _, e := c.StopRuntime(context.Background(), command.OperationID); e != nil {
		t.Fatal(e)
	}
	mu.Lock()
	defer mu.Unlock()
	if helperCalls != 1 || completionCalls != 2 {
		t.Fatal(helperCalls, completionCalls)
	}
}
func TestLifecycleConfigRequiresHelper(t *testing.T) {
	c := Config{ServerURL: "https://example.test", ServerCAFile: "/a", NodeCAFile: "/b", TicketFile: "/c", StateDirectory: "/d", LifecycleReconciliation: true}
	if c.Validate() == nil {
		t.Fatal("lifecycle enabled without helper")
	}
	c.HelperSocket = "/helper.sock"
	if e := c.Validate(); e != nil {
		t.Fatal(e)
	}
}

func stopAuthorization(c machines.Command, id string) machines.StopAuthorization {
	return machines.StopAuthorization{StopOperationID: id, Grant: executiongrant.Grant{Payload: executiongrant.Payload{Scope: executiongrant.StopScope, StopOperationID: id, OperationID: c.OperationID, CommandSHA256: c.SHA256(), NodeID: c.NodeID, NodeGenerationSHA256: c.NodeGeneration}}}
}

func TestAuthorizedStopRejectsForeignGrantBeforeJournal(t *testing.T) {
	command := testAssignedCommand()
	open, dir := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/nodes/commands/authorize-stop" {
			t.Error(r.URL.Path)
			http.Error(w, "unexpected", 500)
			return
		}
		auth := stopAuthorization(command, strings.Repeat("d", 32))
		auth.Grant.Payload.CommandSHA256 = strings.Repeat("f", 64)
		json.NewEncoder(w).Encode(auth)
	}))
	c := open()
	defer c.Close()
	seedRuntimeInbox(t, c, command)
	c.cfg.HelperSocket = "/fake/helper.sock"
	c.SetRuntimeAuthorizedStop(func(context.Context, string, machines.Command, executiongrant.Grant, string) (hostruntime.PersistentStatus, error) {
		t.Fatal("foreign grant reached helper")
		return hostruntime.PersistentStatus{}, nil
	})
	if _, e := c.StopRuntime(context.Background(), command.OperationID); e == nil {
		t.Fatal("foreign grant accepted")
	}
	if _, e := os.Lstat(filepath.Join(dir, "runtime-stops")); !os.IsNotExist(e) {
		t.Fatal("invalid authority persisted", e)
	}
}
func TestStopOutboxRecoversTemporaryAndRejectsSymlink(t *testing.T) {
	command := testAssignedCommand()
	open, dir := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("unexpected request", r.URL.Path) }))
	c := open()
	defer c.Close()
	seedRuntimeInbox(t, c, command)
	journal := filepath.Join(dir, "runtime-stops")
	if e := c.ensureCommandInbox(journal); e != nil {
		t.Fatal(e)
	}
	temporary := filepath.Join(journal, ".pending-crashed")
	if e := os.WriteFile(temporary, []byte("partial"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, exists, e := c.readStop(command); e != nil || exists {
		t.Fatal(exists, e)
	}
	if _, e := os.Lstat(temporary); !os.IsNotExist(e) {
		t.Fatal(e)
	}
	target := filepath.Join(t.TempDir(), "outside")
	if e := os.WriteFile(target, []byte("keep"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink(target, filepath.Join(journal, command.OperationID+".json")); e != nil {
		t.Fatal(e)
	}
	if _, _, e := c.readStop(command); e == nil {
		t.Fatal("symlink accepted")
	}
	if raw, e := os.ReadFile(target); e != nil || string(raw) != "keep" {
		t.Fatal(string(raw), e)
	}
}
func TestAuthorizedStopResumesLostHelperReplyWithFreshGrant(t *testing.T) {
	command := testAssignedCommand()
	var mu sync.Mutex
	helperCalls, authorizations := 0, 0
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/nodes/commands/authorize-stop":
			mu.Lock()
			authorizations++
			mu.Unlock()
			json.NewEncoder(w).Encode(stopAuthorization(command, strings.Repeat("d", 32)))
		case "/v1/nodes/commands/observe":
			acceptRuntimeReport(t, w, r, command)
		case "/v1/nodes/commands/stopped":
			json.NewEncoder(w).Encode(map[string]any{"receipt": stopCompletion(command, strings.Repeat("d", 32)), "replayed": false})
		default:
			t.Error(r.URL.Path)
			http.Error(w, "unexpected", 500)
		}
	}))
	attach := func(c *Client) {
		c.cfg.HelperSocket = "/fake/helper.sock"
		c.SetRuntimeAuthorizedStop(func(context.Context, string, machines.Command, executiongrant.Grant, string) (hostruntime.PersistentStatus, error) {
			mu.Lock()
			defer mu.Unlock()
			helperCalls++
			if helperCalls == 1 {
				return hostruntime.PersistentStatus{}, errors.New("lost helper reply after stop")
			}
			return stoppedRuntime(command), nil
		})
	}
	c := open()
	seedRuntimeInbox(t, c, command)
	attach(c)
	if _, e := c.StopRuntime(context.Background(), command.OperationID); e == nil {
		t.Fatal("lost reply accepted")
	}
	c.Close()
	c = open()
	defer c.Close()
	attach(c)
	if _, e := c.StopRuntime(context.Background(), command.OperationID); e != nil {
		t.Fatal(e)
	}
	mu.Lock()
	defer mu.Unlock()
	if helperCalls != 2 || authorizations != 2 {
		t.Fatal(helperCalls, authorizations)
	}
}

func TestLifecycleRecoversStopAckBeforeHelperOrChangedDesired(t *testing.T) {
	for _, desired := range []string{"stopped", "deleted"} {
		t.Run(desired, func(t *testing.T) {
			command := testAssignedCommand()
			stopID := strings.Repeat("d", 32)
			deleteID := strings.Repeat("e", 32)
			var completionCalls, lookupCalls, stopCalls, deleteCalls atomic.Int32
			open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v1/nodes/commands/next":
					json.NewEncoder(w).Encode(map[string]any{"command": nil})
				case "/v1/nodes/commands/authorize-stop":
					json.NewEncoder(w).Encode(stopAuthorization(command, stopID))
				case "/v1/nodes/commands/observe":
					acceptRuntimeReport(t, w, r, command)
				case "/v1/nodes/commands/stopped":
					if completionCalls.Add(1) == 1 {
						http.Error(w, "completion committed but reply lost", 500)
						return
					}
					json.NewEncoder(w).Encode(map[string]any{"receipt": stopCompletion(command, stopID), "replayed": true})
				case "/v1/nodes/commands/desired":
					if completionCalls.Load() != 2 {
						t.Error("desired polled before stop ACK recovery")
					}
					json.NewEncoder(w).Encode(lifecycleDesired(command, desired))
				case "/v1/nodes/commands/authorize-delete":
					json.NewEncoder(w).Encode(machines.DeleteAuthorization{DeleteOperationID: deleteID, Grant: executiongrant.Grant{Payload: executiongrant.Payload{Scope: executiongrant.DeleteScope, DeleteOperationID: deleteID, OperationID: command.OperationID, CommandSHA256: command.SHA256(), NodeID: command.NodeID, NodeGenerationSHA256: command.NodeGeneration}}})
				case "/v1/nodes/commands/deleted":
					json.NewEncoder(w).Encode(map[string]any{"receipt": machines.DeletionCompletion{MachineID: command.MachineID, OperationID: deleteID, CreateOperationID: command.OperationID, NodeID: command.NodeID, CommandSHA256: command.SHA256(), ObservedState: "deleted", ResourcesReleased: true, CompletedAt: time.Now().UTC()}, "replayed": false})
				default:
					t.Error(r.URL.Path)
					http.Error(w, "unexpected", 500)
				}
			}))
			attach := func(c *Client) {
				configureLifecycle(c, func(context.Context, string, string) (*hostruntime.PersistentStatus, error) {
					lookupCalls.Add(1)
					return nil, errors.New("helper unavailable")
				}, func(context.Context, string, machines.Command, executiongrant.Grant) (hostruntime.PersistentStatus, error) {
					return hostruntime.PersistentStatus{}, errors.New("unexpected start")
				}, func(context.Context, string, machines.Command, executiongrant.Grant, string) (hostruntime.PersistentStatus, error) {
					stopCalls.Add(1)
					return stoppedRuntime(command), nil
				})
				c.SetRuntimeDelete(func(context.Context, string, machines.Command, executiongrant.Grant, string) (hostruntime.DeleteReceipt, error) {
					deleteCalls.Add(1)
					return hostruntime.DeleteReceipt{Version: 1, Scope: "persistent_linux_delete", OriginalOperationID: command.OperationID, CommandSHA256: command.SHA256(), DeleteOperationID: deleteID, ProfileSHA256: strings.Repeat("c", 64), DeletedAt: time.Now().UTC(), RuntimeStopped: true, DisksRemoved: true}, nil
				})
			}
			c := open()
			seedRuntimeInbox(t, c, command)
			attach(c)
			if _, e := c.StopRuntime(context.Background(), command.OperationID); e == nil {
				t.Fatal("lost reply accepted")
			}
			c.Close()
			c = open()
			defer c.Close()
			attach(c)
			if e := c.ReconcileLifecycle(context.Background()); e != nil {
				t.Fatal(e)
			}
			saved, exists, e := c.readStop(command)
			if e != nil || !exists || saved.Completion == nil {
				t.Fatal("stop ACK not recovered", exists, e)
			}
			if lookupCalls.Load() != 0 || stopCalls.Load() != 1 || completionCalls.Load() != 2 {
				t.Fatal(lookupCalls.Load(), stopCalls.Load(), completionCalls.Load())
			}
			if desired == "deleted" && deleteCalls.Load() != 1 {
				t.Fatal("changed desired deletion not processed", deleteCalls.Load())
			}
		})
	}
}

func TestAuthorizedStopRequiresAssignmentBeforeSavingProof(t *testing.T) {
	command := testAssignedCommand()
	stopID := strings.Repeat("d", 32)
	wrongMode := stoppedRuntime(command)
	wrongMode.GuestBootID = ""
	wrongMode.Evidence = hostruntime.Evidence{CleanupVerified: true}
	wrongMode.NetworkMode = "restricted_ipv4_egress"
	explicit := stoppedRuntime(command)
	shape := command.Template.EffectiveRuntimeProfile()
	explicit.RuntimeProfile, explicit.RuntimeProfileSHA256 = &shape, shape.SHA256()
	for name, mismatch := range map[string]hostruntime.PersistentStatus{"network": wrongMode, "explicit profile": explicit} {
		t.Run(name, func(t *testing.T) {
			if !mismatch.ValidObservation() {
				t.Fatal("expected independently valid stop")
			}
			var authorizations, helpers, observations, completions atomic.Int32
			open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v1/nodes/commands/authorize-stop":
					authorizations.Add(1)
					json.NewEncoder(w).Encode(stopAuthorization(command, stopID))
				case "/v1/nodes/commands/observe":
					observations.Add(1)
					acceptRuntimeReport(t, w, r, command)
				case "/v1/nodes/commands/stopped":
					completions.Add(1)
					json.NewEncoder(w).Encode(map[string]any{"receipt": stopCompletion(command, stopID)})
				default:
					t.Error(r.URL.Path)
					http.Error(w, "unexpected", 500)
				}
			}))
			attach := func(c *Client) {
				c.cfg.HelperSocket = "/fixture"
				c.SetRuntimeAuthorizedStop(func(context.Context, string, machines.Command, executiongrant.Grant, string) (hostruntime.PersistentStatus, error) {
					if helpers.Add(1) == 1 {
						return mismatch, nil
					}
					return stoppedRuntime(command), nil
				})
			}
			c := open()
			defer c.Close()
			seedRuntimeInbox(t, c, command)
			attach(c)
			if err := c.reportRuntime(t.Context(), mismatch, command); err == nil {
				t.Fatal("accepted mismatched observation")
			}
			old := runtimeReportState{Version: 1, Report: machines.RuntimeObservation{
				ReportKey: strings.Repeat("4", 32), OperationID: command.OperationID, CommandSHA256: command.SHA256(),
				ObservedAt: time.Now().UTC(), Status: mismatch,
			}}
			if _, err := c.flushRuntimeReport(t.Context(), old, command); err == nil {
				t.Fatal("replayed mismatched observation")
			}
			if _, err := c.StopRuntime(t.Context(), command.OperationID); err == nil {
				t.Fatal("accepted mismatched stop")
			}
			pending, exists, err := c.readStop(command)
			if err != nil || !exists || pending.StopOperationID != stopID || pending.Status != nil || pending.Completion != nil {
				t.Fatal("expected only the pending stop identity", err)
			}
			if observations.Load() != 0 || completions.Load() != 0 {
				t.Fatal("published mismatched stop")
			}
			c.Close()
			c = open()
			defer c.Close()
			attach(c)
			if _, err := c.StopRuntime(t.Context(), command.OperationID); err != nil {
				t.Fatal(err)
			}
			completed, exists, err := c.readStop(command)
			if err != nil || !exists || completed.Completion == nil {
				t.Fatal("missing completion after corrected retry", err)
			}
			completed.Status = &mismatch
			if err := c.saveStop(completed); err != nil {
				t.Fatal(err)
			}
			if _, err := c.StopRuntime(t.Context(), command.OperationID); err == nil {
				t.Fatal("replayed mismatched completed stop")
			}
			if authorizations.Load() != 2 || helpers.Load() != 2 || observations.Load() != 1 || completions.Load() != 1 {
				t.Fatal("unexpected stop delivery counts", authorizations.Load(), helpers.Load(), observations.Load(), completions.Load())
			}
		})
	}
}
