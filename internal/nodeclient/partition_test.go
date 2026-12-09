package nodeclient

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
)

// M7-02 node/CP partition drill, node half. While the control plane is
// unreachable the node keeps its existing runtime running, starts nothing,
// and never stops or deletes without a fresh CP grant, even when the last
// desired state it saw was "stopped". After the partition heals it continues
// on the same runtime without launching a duplicate.
func TestPartitionedNodeKeepsRuntimeAndMutatesNothing(t *testing.T) {
	command := testAssignedCommand()
	var partition atomic.Int32 // 0 healed, 1 full partition, 2 desired visible but grants unreachable
	var mu sync.Mutex
	received := false
	desired := "running"
	var starts, stops, deletes, observed atomic.Int32
	var actual *hostruntime.PersistentStatus
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mode := partition.Load()
		cut := func() {
			// Drop the connection like a partition: no HTTP status at all.
			if hj, ok := w.(http.Hijacker); ok {
				if conn, _, e := hj.Hijack(); e == nil {
					conn.Close()
					return
				}
			}
			http.Error(w, "unreachable", 503)
		}
		if mode == 1 || (mode == 2 && r.URL.Path != "/v1/nodes/commands/desired") {
			cut()
			return
		}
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
			json.NewEncoder(w).Encode(lifecycleDesired(command, desired))
		case "/v1/nodes/commands/authorize-start":
			json.NewEncoder(w).Encode(executiongrant.Grant{})
		case "/v1/nodes/commands/observe":
			observed.Add(1)
			acceptRuntimeReport(t, w, r, command)
		default:
			http.Error(w, "unexpected", 404)
		}
	}))
	c := open()
	defer c.Close()
	configureLifecycle(c, func(context.Context, string, string) (*hostruntime.PersistentStatus, error) {
		mu.Lock()
		defer mu.Unlock()
		return actual, nil
	}, func(context.Context, string, machines.Command, executiongrant.Grant) (hostruntime.PersistentStatus, error) {
		starts.Add(1)
		mu.Lock()
		defer mu.Unlock()
		s := runtimeStatusFixture(command)
		actual = &s
		return s, nil
	}, func(context.Context, string, machines.Command, executiongrant.Grant, string) (hostruntime.PersistentStatus, error) {
		stops.Add(1)
		return hostruntime.PersistentStatus{}, errors.New("stop must not run without fresh authority")
	})
	c.SetRuntimeDelete(func(context.Context, string, machines.Command, executiongrant.Grant, string) (hostruntime.DeleteReceipt, error) {
		deletes.Add(1)
		return hostruntime.DeleteReceipt{}, errors.New("delete must not run without fresh authority")
	})
	if e := c.ReconcileLifecycle(context.Background()); e != nil {
		t.Fatal("healthy reconcile", e)
	}
	if starts.Load() != 1 {
		t.Fatal("initial start", starts.Load())
	}
	before := observed.Load()

	partition.Store(1)
	for i := 0; i < 3; i++ {
		if e := c.ReconcileLifecycle(context.Background()); e == nil || !Retryable(e) {
			t.Fatal("partition must surface as a retryable CP error", e)
		}
	}
	// The CP now wants the machine stopped, but only the desired-state read
	// gets through; stop authorization does not.
	mu.Lock()
	desired = "stopped"
	mu.Unlock()
	partition.Store(2)
	if e := c.ReconcileLifecycle(context.Background()); e == nil {
		t.Fatal("stop proceeded without fresh authorization")
	}
	mu.Lock()
	running := actual != nil && actual.State == "running"
	mu.Unlock()
	if starts.Load() != 1 || stops.Load() != 0 || deletes.Load() != 0 || !running {
		t.Fatalf("partition mutated runtime: starts=%d stops=%d deletes=%d running=%v", starts.Load(), stops.Load(), deletes.Load(), running)
	}

	mu.Lock()
	desired = "running"
	mu.Unlock()
	partition.Store(0)
	if e := c.ReconcileLifecycle(context.Background()); e != nil {
		t.Fatal("reconcile after heal", e)
	}
	mu.Lock()
	running = actual != nil && actual.State == "running"
	mu.Unlock()
	// The unchanged runtime was already reported before the partition; the
	// durable report receipt suppresses a redundant one.
	if starts.Load() != 1 || stops.Load() != 0 || !running || observed.Load() != before {
		t.Fatal("heal launched a duplicate or changed the runtime", starts.Load(), observed.Load(), before)
	}
}
