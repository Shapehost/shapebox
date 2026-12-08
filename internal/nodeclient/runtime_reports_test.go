package nodeclient

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func runtimeStatusFixture(c machines.Command) hostruntime.PersistentStatus {
	boot := "01234567-89ab-cdef-0123-456789abcdef"
	return hostruntime.PersistentStatus{Version: 1, Scope: "persistent_linux_runtime", NetworkMode: "isolated_no_nic", OperationID: c.OperationID, CommandSHA256: c.SHA256(), ProfileSHA256: strings.Repeat("d", 64), State: "running", GuestBootID: boot, StartedAt: time.Now().UTC().Add(-time.Minute), Evidence: hostruntime.Evidence{GuestReady: true, BlockProbeVerified: true, VMState: "Running", GuestBootID: boot, RuntimeUID: 61001, SeccompMode: 2, CgroupVerified: true, NetworkNamespaceVerified: true, ChrootVerified: true, CgroupLimits: map[string]string{"memory.max": "805306368", "cpu.max": "100000 100000", "pids.max": "64"}}}
}
func reportReceipt(in machines.RuntimeObservation, c machines.Command) machines.ObservationReceipt {
	return machines.ObservationReceipt{ReportKey: in.ReportKey, OperationID: c.OperationID, MachineID: c.MachineID, NodeID: c.NodeID, CommandSHA: c.SHA256(), ReportedState: in.Status.State, ObservedState: in.Status.State, Applied: true, ReceivedAt: time.Now().UTC(), ReservationsHeld: true}
}
func acceptRuntimeReport(t *testing.T, w http.ResponseWriter, r *http.Request, c machines.Command) {
	t.Helper()
	var in machines.RuntimeObservation
	if e := json.NewDecoder(r.Body).Decode(&in); e != nil {
		t.Error(e)
	}
	json.NewEncoder(w).Encode(map[string]any{"receipt": reportReceipt(in, c), "replayed": false})
}
func seedRuntimeInbox(t *testing.T, c *Client, command machines.Command) {
	t.Helper()
	dir := filepath.Join(c.cfg.StateDirectory, "command-inbox")
	if e := c.ensureCommandInbox(dir); e != nil {
		t.Fatal(e)
	}
	raw, e := canonicalCommand(command)
	if e != nil {
		t.Fatal(e)
	}
	if e = writeCommandImmutable(dir, command.OperationID+".command.json", raw); e != nil {
		t.Fatal(e)
	}
	receipt := machines.CommandReceipt{OperationID: command.OperationID, AssignmentID: command.AssignmentID, NodeID: command.NodeID, CommandSHA256: command.SHA256(), ReceivedAt: time.Now().UTC(), Scope: "assignment_received"}
	raw, _ = json.Marshal(receipt)
	if e = writeCommandImmutable(dir, command.OperationID+".receipt.json", raw); e != nil {
		t.Fatal(e)
	}
}
func TestRuntimeReportsPersistReplayAndReconcileWithoutLaunch(t *testing.T) {
	command := testAssignedCommand()
	status := runtimeStatusFixture(command)
	var mu sync.Mutex
	var reports []machines.RuntimeObservation
	var dir string
	open, stateDir := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.URL.Path != "/v1/nodes/commands/observe" {
			t.Error("unexpected request", r.URL.Path)
			http.Error(w, "bad", 500)
			return
		}
		var in machines.RuntimeObservation
		if e := json.NewDecoder(r.Body).Decode(&in); e != nil {
			t.Error(e)
		}
		raw, e := readCommandFile(filepath.Join(dir, "runtime-reports", command.OperationID+".json"))
		var saved runtimeReportState
		if e != nil || json.Unmarshal(raw, &saved) != nil || saved.Report.ReportKey != in.ReportKey || saved.Receipt != nil {
			t.Error("HTTP before durable pending report", e)
		}
		reports = append(reports, in)
		if len(reports) == 1 {
			http.Error(w, "lost response", 500)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"receipt": reportReceipt(in, command), "replayed": len(reports) == 2})
	}))
	dir = stateDir
	c := open()
	c.cfg.HelperSocket = "/fake/helper.sock"
	seedRuntimeInbox(t, c, command)
	if e := c.reportRuntime(context.Background(), status, command); e == nil {
		t.Fatal("lost response not propagated")
	}
	c.Close()
	c = open()
	defer c.Close()
	c.cfg.HelperSocket = "/fake/helper.sock"
	lookups := 0
	c.SetRuntimeLookup(func(context.Context, string, string) (*hostruntime.PersistentStatus, error) {
		lookups++
		return &status, nil
	})
	if e := c.ReconcileRuntimes(context.Background()); e != nil {
		t.Fatal(e)
	}
	mu.Lock()
	if len(reports) != 2 || !reflect.DeepEqual(reports[0], reports[1]) {
		t.Fatal("retry changed report", reports)
	}
	mu.Unlock()
	if lookups != 1 {
		t.Fatal(lookups)
	}
	stopped := status
	stopped.State = "stopped"
	end := time.Now().UTC().Add(-time.Second)
	stopped.StoppedAt = &end
	stopped.Evidence.CleanupVerified = true
	status = stopped
	if e := c.ReconcileRuntimes(context.Background()); e != nil {
		t.Fatal(e)
	}
	if e := c.ReconcileRuntimes(context.Background()); e != nil {
		t.Fatal(e)
	}
	mu.Lock()
	if len(reports) != 3 || reports[2].Status.State != "stopped" || reports[2].ReportKey == reports[0].ReportKey {
		t.Fatal("terminal reporting or deduplication failed")
	}
	mu.Unlock()
	c.SetRuntimeLookup(func(context.Context, string, string) (*hostruntime.PersistentStatus, error) {
		return nil, errors.New("ownership uncertain")
	})
	if e := c.ReconcileRuntimes(context.Background()); e == nil {
		t.Fatal("uncertainty hidden")
	}
}
func TestRuntimeReportsRejectInvalidEvidenceAndDurabilityFailure(t *testing.T) {
	command := testAssignedCommand()
	calls := 0
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls++; http.Error(w, "unexpected", 500) }))
	c := open()
	defer c.Close()
	seedRuntimeInbox(t, c, command)
	status := runtimeStatusFixture(command)
	status.Evidence.ChrootVerified = false
	if e := c.reportRuntime(context.Background(), status, command); e == nil {
		t.Fatal("invalid evidence accepted")
	}
	status = runtimeStatusFixture(command)
	if e := os.WriteFile(c.runtimeReportsDir(), []byte("blocked"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := c.reportRuntime(context.Background(), status, command); e == nil {
		t.Fatal("unsafe outbox accepted")
	}
	if calls != 0 {
		t.Fatal("report sent before durable validation")
	}
}
