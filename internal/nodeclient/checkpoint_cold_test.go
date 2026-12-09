package nodeclient

import (
	"context"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCheckpointColdLostCompletionReplaysWithoutRelaunch(t *testing.T) {
	testColdCompletionEnvelope(t, true)
}
func TestCheckpointColdInitialCompletionAllowsDiscovery(t *testing.T) {
	testColdCompletionEnvelope(t, false)
}
func testColdCompletionEnvelope(t *testing.T, lost bool) {
	old, _, abort := nodeAbortFixture(t)
	_, resumed := checkpointLifecycleFixture(t)
	command := old
	command.Version = 6
	command.Action = "machine.checkpoint.cold-recover"
	command.CheckpointResume = nil
	command.OperationID = strings.Repeat("7", 32)
	command.AssignmentID = strings.Repeat("8", 32)
	command.Generation++
	command.PreviousOperationID = old.OperationID
	command.PreviousCommandSHA256 = old.SHA256()
	command.DiskOwnerOperationID = command.OperationID
	q := hostruntime.CheckpointColdRecoveryCommand{Version: 1, Abort: abort, Identity: checkpoint.ResumeIdentity{OperationID: command.OperationID, AssignmentID: command.AssignmentID, AssignmentEpoch: 1, MachineGeneration: command.Generation, NodeGenerationSHA256: command.NodeGeneration}, IssuedAt: time.Now().UTC(), ProcessLossAcknowledged: true, DiskConsistency: hostruntime.CheckpointColdDiskConsistency}
	command.CheckpointColdRecovery = &q
	q.MachineCommandSHA256 = command.MachineCommandPreimageSHA256()
	if !command.Valid() {
		t.Fatal("command")
	}
	for _, mutate := range []func(*machines.Command){func(c *machines.Command) { c.Template.Name = "changed" }, func(c *machines.Command) { c.ReservedDiskMiB++ }, func(c *machines.Command) { c.NodeGeneration = strings.Repeat("f", 64) }, func(c *machines.Command) { c.PreviousOperationID = strings.Repeat("9", 32) }} {
		changed := command
		mutate(&changed)
		if changed.Valid() || changed.SHA256() != "" {
			t.Fatal("outer authority changed without rebinding")
		}
	}
	for version := 1; version <= 5; version++ {
		changed := command
		changed.Version = version
		if changed.Valid() {
			t.Fatal("cold payload accepted in legacy version", version)
		}
	}

	result := hostruntime.CheckpointColdRecoveryResult{Version: 1, Command: q, Status: resumed.Status, Runtime: resumed.Runtime, CurrentCompatibility: q.Abort.Command.Resume.Manifest.Compatibility, CompletedAt: q.IssuedAt, ProcessStateLost: true}
	result.Status.OperationID = command.OperationID
	result.Status.CommandSHA256 = command.SHA256()
	result.Status.StartedAt = q.IssuedAt
	result.Status.GuestBootID = "01234567-89ab-cdef-0123-456789abcdee"
	result.Status.Evidence.GuestBootID = result.Status.GuestBootID
	result.Runtime.OperationID = command.OperationID
	result.Runtime.CommandSHA256 = command.SHA256()
	if !result.ValidFor(q) {
		t.Fatal("result")
	}
	calls, lookups, discoveries := 0, 0, 0
	sc, _ := nodeCheckpointFixture()
	sc.Source.Generation = command.Generation + 1
	sc.Source.DiskOwnerOperationID = command.OperationID
	sc.Source.StartOperationID = strings.Repeat("6", 32)
	sc.ColdOrigin = &hostruntime.CheckpointColdOrigin{Version: 1, ColdOperationID: command.OperationID, ColdCommandSHA256: command.SHA256(), ColdMachineCommandSHA256: q.MachineCommandSHA256, ColdResultSHA256: strings.Repeat("a", 64), ColdGeneration: command.Generation, TargetProfileSHA256: sc.Source.ProfileSHA256, SourceDiskOwnerOperationID: strings.Repeat("4", 32), SourceCleanupOperationID: strings.Repeat("5", 32), SourceCleanupSHA256: strings.Repeat("b", 64)}
	discovery := hostruntime.CheckpointDiscovery{Version: 1, CheckpointID: sc.CheckpointID, ChallengeID: strings.Repeat("e", 32), Source: sc.Source, Resources: sc.Resources, ColdOrigin: sc.ColdOrigin, IssuedAt: time.Now().UTC(), ExpiresAt: time.Now().UTC().Add(30 * time.Second)}
	if !discovery.Valid() {
		t.Fatal("discovery fixture")
	}

	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/nodes/checkpoints/cold-complete":
			calls++
			if lost && calls == 1 {
				http.Error(w, "lost", 503)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"replayed": lost, "cold_recovery": machines.CheckpointColdOperation{OperationID: command.OperationID, CheckpointID: q.Abort.Command.Resume.Manifest.CheckpointID, Command: command, Receipt: &result}})
		case "/v1/nodes/checkpoints/next":
			json.NewEncoder(w).Encode(map[string]any{"checkpoint": machines.CheckpointOperation{ID: discovery.CheckpointID, NodeID: command.NodeID, State: "discovering", Discovery: discovery}})
		case "/v1/nodes/checkpoints/cold-next":
			json.NewEncoder(w).Encode(map[string]any{"cold_recovery": nil})
		case "/v1/nodes/checkpoints/discovery-authorize":
			now := time.Now().UTC()
			json.NewEncoder(w).Encode(map[string]any{"grant": executiongrant.Grant{Payload: executiongrant.Payload{Scope: executiongrant.CheckpointDiscoveryScope, CommandSHA256: discovery.SHA256(), NodeID: command.NodeID, NodeGenerationSHA256: discovery.Source.NodeGenerationSHA256, OperationID: discovery.Source.SuspendOperationID, IssuedAt: now, ExpiresAt: now.Add(25 * time.Second)}}})
		case "/v1/nodes/checkpoints/discovery-complete":
			discoveries++
			json.NewEncoder(w).Encode(map[string]any{"checkpoint": machines.CheckpointOperation{ID: discovery.CheckpointID, NodeID: command.NodeID, State: "suspending", Discovery: discovery, SuspendCommand: &sc}, "replayed": false})
		case "/v1/nodes/commands/ack":
			json.NewEncoder(w).Encode(machines.CommandReceipt{OperationID: command.OperationID, AssignmentID: command.AssignmentID, NodeID: command.NodeID, CommandSHA256: command.SHA256(), Scope: "assignment_received", ReceivedAt: time.Now().UTC()})
		default:
			t.Error("unexpected request", r.URL.Path)
			http.Error(w, "unexpected", 403)
		}
	}))
	c := open()
	c.cfg.HelperSocket = "/fixture"
	runtime := CheckpointRuntime{Discover: func(context.Context, string, hostruntime.CheckpointDiscovery, executiongrant.Grant) (hostruntime.CheckpointDiscoveryResult, error) {
		return hostruntime.CheckpointDiscoveryResult{Version: 1, Discovery: discovery, RequestSHA256: discovery.SHA256(), Compatibility: sc.Compatibility, ProfileSHA256: sc.Source.ProfileSHA256, GuestBootID: sc.Source.GuestBootID, ObservedAt: discovery.IssuedAt}, nil
	}, ColdLookup: func(context.Context, string, hostruntime.CheckpointColdRecoveryCommand) (hostruntime.CheckpointColdRecoveryResult, bool, error) {
		lookups++
		return result, true, nil
	}, Cold: func(context.Context, string, hostruntime.CheckpointColdRecoveryCommand, executiongrant.Grant) (hostruntime.CheckpointColdRecoveryResult, error) {
		t.Fatal("historical result relaunched")
		return result, nil
	}}
	c.SetCheckpointRuntime(runtime)
	state := checkpointState{Version: 1, Phase: "cold", CheckpointID: q.Abort.Command.Resume.Manifest.CheckpointID, SHA256: command.SHA256(), Cold: &command}
	if e := c.saveCheckpoint(state); e != nil {
		t.Fatal(e)
	}
	if e := c.flushCheckpoint(context.Background(), state); (lost && e == nil) || (!lost && e != nil) {
		t.Fatal("initial completion", e)
	}
	c.Close()
	c = open()
	defer c.Close()
	c.cfg.HelperSocket = "/fixture"
	c.SetCheckpointRuntime(runtime)
	records, e := c.readCheckpoints()
	if e != nil {
		t.Fatal(e)
	}
	if e = c.flushCheckpoint(context.Background(), records[state.key()]); e != nil {
		t.Fatal(e)
	}
	commands, receipts, e := c.readCommandInbox(filepath.Join(c.cfg.StateDirectory, "command-inbox"))
	if e != nil || !validCommandReceipt(receipts[command.OperationID], commands[command.OperationID]) || lookups != 1 || (lost && calls != 2) || (!lost && calls != 1) {
		t.Fatal("missing lifecycle or repeated helper", e, lookups, calls)
	}
	if e = c.ReconcileCheckpoints(context.Background()); e != nil {
		t.Fatal("descendant discovery blocked", e)
	}
	if discoveries != 1 {
		t.Fatal("descendant discovery not acknowledged", discoveries)
	}
	records, e = c.readCheckpoints()
	if e != nil {
		t.Fatal(e)
	}
	for _, record := range records {
		if record.Phase == "cold" {
			t.Fatal("completed cold cache retained")
		}
	}

}
