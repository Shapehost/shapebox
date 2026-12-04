package nodeclient

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"github.com/ccycv/agents-cloud/internal/machines"
)

func suspendedLookupError(c machines.Command) error {
	return &hostruntime.SuspendedRuntimeError{Runtime: hostruntime.SuspendedRuntime{Version: 1, Scope: "persistent_runtime_suspended", OperationID: c.OperationID, CommandSHA256: c.SHA256(), SuspendOperationID: strings.Repeat("c", 32), CheckpointID: strings.Repeat("d", 32)}}
}

// lifecycleLookupCase runs one lifecycle and one runtime reconciliation pass
// against a lookup answer and records every control-plane route used.
func lifecycleLookupCase(t *testing.T, command machines.Command, lookup RuntimeLookup) (lifecycleErr, runtimeErr error, paths map[string]int, helper map[string]int) {
	t.Helper()
	return lifecycleDesiredLookupCase(t, command, "running", lookup)
}

// lifecycleDesiredLookupCase is lifecycleLookupCase with the control plane
// answering the given desired state.
func lifecycleDesiredLookupCase(t *testing.T, command machines.Command, desired string, lookup RuntimeLookup) (lifecycleErr, runtimeErr error, paths map[string]int, helper map[string]int) {
	t.Helper()
	var mu sync.Mutex
	paths, helper = map[string]int{}, map[string]int{}
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths[r.URL.Path]++
		mu.Unlock()
		switch r.URL.Path {
		case "/v1/nodes/commands/next":
			json.NewEncoder(w).Encode(map[string]any{"command": nil})
		case "/v1/nodes/commands/desired":
			json.NewEncoder(w).Encode(lifecycleDesired(command, desired))
		case "/v1/nodes/commands/observe":
			acceptRuntimeReport(t, w, r, command)
		default:
			http.Error(w, "unexpected", 500)
		}
	}))
	c := open()
	t.Cleanup(func() { c.Close() })
	seedRuntimeInbox(t, c, command)
	configureLifecycle(c, lookup, func(context.Context, string, machines.Command, executiongrant.Grant) (hostruntime.PersistentStatus, error) {
		mu.Lock()
		helper["start"]++
		mu.Unlock()
		return hostruntime.PersistentStatus{}, errors.New("unexpected start")
	}, func(context.Context, string, machines.Command, executiongrant.Grant, string) (hostruntime.PersistentStatus, error) {
		mu.Lock()
		helper["stop"]++
		mu.Unlock()
		return hostruntime.PersistentStatus{}, errors.New("unexpected stop")
	})
	lifecycleErr = c.ReconcileLifecycle(context.Background())
	runtimeErr = c.ReconcileRuntimes(context.Background())
	mu.Lock()
	defer mu.Unlock()
	return lifecycleErr, runtimeErr, paths, helper
}

func TestLifecycleSuspendedLookupIsQuietAndTakesNoAction(t *testing.T) {
	command := testAssignedCommand()
	lifecycleErr, runtimeErr, paths, helper := lifecycleLookupCase(t, command, func(_ context.Context, _ string, id string) (*hostruntime.PersistentStatus, error) {
		return nil, suspendedLookupError(command)
	})
	if lifecycleErr != nil || runtimeErr != nil {
		t.Fatal("suspended checkpoint counted as failure", lifecycleErr, runtimeErr)
	}
	// As before, the suspended source gets no desired poll, report or helper action.
	if paths["/v1/nodes/commands/desired"] != 0 || paths["/v1/nodes/commands/observe"] != 0 || len(helper) != 0 {
		t.Fatal(paths, helper)
	}
	for path := range paths {
		if path != "/v1/nodes/commands/next" {
			t.Fatal("unexpected control-plane call", path)
		}
	}
}

func TestLifecycleRecoveryRequiredLookupStillFails(t *testing.T) {
	command := testAssignedCommand()
	other := command
	other.OperationID = strings.Repeat("9", 32)
	for name, failure := range map[string]error{
		// The helper's 409 for an inconsistent record set.
		"inconsistent": errors.New("helper probe rejected"),
		// A suspended answer bound to another command is not this assignment's state.
		"foreign suspended": suspendedLookupError(other),
		// Another operation id with this command's hash is not this assignment.
		"foreign operation id": func() error {
			e := suspendedLookupError(command).(*hostruntime.SuspendedRuntimeError)
			e.Runtime.OperationID = strings.Repeat("9", 32)
			return e
		}(),
		// The same operation with another command hash is not this assignment either.
		"foreign command hash": func() error {
			e := suspendedLookupError(command).(*hostruntime.SuspendedRuntimeError)
			e.Runtime.CommandSHA256 = strings.Repeat("e", 64)
			return e
		}(),
	} {
		t.Run(name, func(t *testing.T) {
			lifecycleErr, runtimeErr, paths, helper := lifecycleLookupCase(t, command, func(context.Context, string, string) (*hostruntime.PersistentStatus, error) {
				return nil, failure
			})
			if lifecycleErr == nil || runtimeErr == nil {
				t.Fatal("recovery required hidden", lifecycleErr, runtimeErr)
			}
			if errors.Is(lifecycleErr, hostruntime.ErrRuntimeSuspended) {
				t.Fatal(lifecycleErr)
			}
			if paths["/v1/nodes/commands/desired"] != 0 || len(helper) != 0 {
				t.Fatal(paths, helper)
			}
		})
	}
}

func TestLifecycleRunningLookupUnchanged(t *testing.T) {
	command := testAssignedCommand()
	running := runtimeStatusFixture(command)
	lifecycleErr, runtimeErr, paths, helper := lifecycleLookupCase(t, command, func(context.Context, string, string) (*hostruntime.PersistentStatus, error) {
		s := running
		return &s, nil
	})
	if lifecycleErr != nil || runtimeErr != nil {
		t.Fatal(lifecycleErr, runtimeErr)
	}
	// The lifecycle pass reports and polls desired; desired running with a live
	// runtime is an inspect replay, not a launch.
	if paths["/v1/nodes/commands/observe"] == 0 || paths["/v1/nodes/commands/desired"] != 1 || helper["start"] != 0 || helper["stop"] != 0 {
		t.Fatal(paths, helper)
	}
}

// Start reads a nil lookup as absent and would request authority to launch.
// A suspended answer must never reach that path.
func TestRuntimeStartRefusesSuspendedLookup(t *testing.T) {
	command := testAssignedCommand()
	var mu sync.Mutex
	paths := map[string]int{}
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths[r.URL.Path]++
		mu.Unlock()
		http.Error(w, "unexpected", 500)
	}))
	c := open()
	defer c.Close()
	seedRuntimeInbox(t, c, command)
	starts := 0
	configureLifecycle(c, func(context.Context, string, string) (*hostruntime.PersistentStatus, error) {
		return nil, suspendedLookupError(command)
	}, func(context.Context, string, machines.Command, executiongrant.Grant) (hostruntime.PersistentStatus, error) {
		starts++
		return hostruntime.PersistentStatus{}, errors.New("unexpected start")
	}, nil)
	if _, e := c.RuntimeCommand(context.Background(), command.OperationID, "start"); !errors.Is(e, hostruntime.ErrRuntimeSuspended) {
		t.Fatal(e)
	}
	mu.Lock()
	defer mu.Unlock()
	if starts != 0 || paths["/v1/nodes/commands/authorize-start"] != 0 {
		t.Fatal(starts, paths)
	}
}
