package nodeclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/runtimeprofile"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func nodeCheckpointFixture() (hostruntime.SuspendCommand, hostruntime.SuspendResult) {
	a := testAssignedCommand()
	h := strings.Repeat("a", 64)
	now := time.Now().UTC().Add(-time.Second)
	shape := runtimeprofile.Legacy()
	c := hostruntime.SuspendCommand{Version: 1, CheckpointID: strings.Repeat("c", 32), Source: checkpoint.Source{ProjectID: strings.Repeat("9", 32), MachineID: a.MachineID, Generation: 1, AssignmentID: a.AssignmentID, AssignmentEpoch: 1, NodeID: a.NodeID, NodeGenerationSHA256: a.NodeGeneration, StartOperationID: a.OperationID, StartCommandSHA256: a.SHA256(), SuspendOperationID: strings.Repeat("d", 32), DiskOwnerOperationID: a.OperationID, ArtifactPolicyID: "policy", NetworkMode: "isolated_no_nic", ProfileSHA256: h, RuntimeProfileSHA256: shape.SHA256(), KernelSHA256: h, RootFSSHA256: h, DataDiskSHA256: h, FirecrackerSHA256: h, JailerSHA256: h, GuestBootID: "01234567-89ab-cdef-0123-456789abcdef"}, Compatibility: checkpoint.Compatibility{Architecture: "amd64", HostID: "lab", HostBootID: "01234567-89ab-cdef-0123-456789abcdee", HostKernel: "6.8", CPUFingerprintSHA256: h, MicrocodeFingerprintSHA256: h, FirecrackerVersion: "1.16.0", JailerVersion: "1.16.0", DeviceLayoutSHA256: h}, Resources: shape, IssuedAt: now}
	m := checkpoint.Manifest{Version: 1, Kind: "execution", Durability: "local-only", SnapshotType: "full", CheckpointID: c.CheckpointID, Source: c.ManifestSource(), Compatibility: c.Compatibility, Resources: shape, Artifacts: checkpoint.Artifacts{Root: checkpoint.Artifact{Bytes: 4096, SHA256: h}, Data: checkpoint.Artifact{Bytes: 4096, SHA256: h}, Memory: checkpoint.Artifact{Bytes: shape.MemoryMiB << 20, SHA256: h}, State: checkpoint.Artifact{Bytes: 4096, SHA256: h}}, CreatedAt: now}
	r := hostruntime.SuspendResult{Version: 1, Command: c, Manifest: m, SourceExit: checkpoint.ExitProof{Runtime: checkpoint.RuntimeIdentity{OperationID: a.OperationID, CommandSHA256: a.SHA256(), HostBootID: c.Compatibility.HostBootID, PID: 100, StartTicks: 1, CgroupDevice: 1, CgroupInode: 1}, ReceiptSHA256: h, ExitedAt: now}, CompletedAt: now}
	return c, r
}
func TestCheckpointLostCompletionReopensWithoutAuthorityOrMutation(t *testing.T) {
	testCheckpointLostCompletion(t, false)
}
func TestCheckpointColdOriginLostCompletion(t *testing.T) { testCheckpointLostCompletion(t, true) }
func testCheckpointLostCompletion(t *testing.T, cold bool) {
	command, result := nodeCheckpointFixture()
	if cold {
		h := strings.Repeat("a", 64)
		command.ColdOrigin = &hostruntime.CheckpointColdOrigin{Version: 1, ColdOperationID: command.Source.DiskOwnerOperationID, ColdCommandSHA256: h, ColdMachineCommandSHA256: h, ColdResultSHA256: h, ColdGeneration: 3, TargetProfileSHA256: command.Source.ProfileSHA256, SourceDiskOwnerOperationID: strings.Repeat("e", 32), SourceCleanupOperationID: strings.Repeat("f", 32), SourceCleanupSHA256: h}
		command.Source.Generation = 4
		result.Command = command
		result.Manifest.Source = command.ManifestSource()
	}

	if !result.ValidFor(command) {
		t.Fatal("invalid fixture")
	}
	completions, lookups := 0, 0
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/nodes/checkpoints/next":
			json.NewEncoder(w).Encode(map[string]any{"checkpoint": machines.CheckpointOperation{ID: command.CheckpointID, NodeID: command.Source.NodeID, State: "suspending", SuspendCommand: &command}})
		case "/v1/nodes/checkpoints/suspend-complete":
			completions++
			if completions == 1 {
				http.Error(w, "lost acknowledgement", 503)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"checkpoint": machines.CheckpointOperation{ID: command.CheckpointID, NodeID: command.Source.NodeID, State: "suspended", SuspendReceipt: &result}})
		default:
			t.Error("unexpected authority/mutation request", r.URL.Path)
			http.Error(w, "denied", 403)
		}
	}))
	c := open()
	c.cfg.HelperSocket = "/fixture"
	c.SetCheckpointRuntime(CheckpointRuntime{SuspendLookup: func(context.Context, string, hostruntime.SuspendCommand) (hostruntime.SuspendResult, bool, error) {
		lookups++
		return result, true, nil
	}})
	if e := c.ReconcileCheckpoints(context.Background()); e == nil {
		t.Fatal("lost acknowledgement hidden")
	}
	c.Close()
	c = open()
	defer c.Close()
	c.cfg.HelperSocket = "/fixture"
	c.SetCheckpointRuntime(CheckpointRuntime{SuspendLookup: func(context.Context, string, hostruntime.SuspendCommand) (hostruntime.SuspendResult, bool, error) {
		t.Error("saved result looked up again")
		return hostruntime.SuspendResult{}, false, errors.New("unexpected")
	}})
	if e := c.ReconcileCheckpoints(context.Background()); e != nil {
		t.Fatal(e)
	}
	if completions != 2 || lookups != 1 {
		t.Fatal(completions, lookups)
	}
	records, e := c.readCheckpoints()
	if e != nil || len(records) != 1 {
		t.Fatal(e)
	}
	for _, r := range records {
		if !r.Completed {
			t.Fatal("completion not durable")
		}
	}
}
func TestCheckpointDiscoveryRefreshHasIndependentJournalIdentity(t *testing.T) {
	c, _ := nodeCheckpointFixture()
	d := hostruntime.CheckpointDiscovery{Version: 1, CheckpointID: c.CheckpointID, ChallengeID: strings.Repeat("e", 32), Source: c.Source, Resources: c.Resources, IssuedAt: time.Now().UTC(), ExpiresAt: time.Now().UTC().Add(30 * time.Second)}
	a, e := checkpointAssigned(machines.CheckpointOperation{ID: c.CheckpointID, NodeID: c.Source.NodeID, State: "discovering", Discovery: d})
	if e != nil {
		t.Fatal(e)
	}
	d.ChallengeID = strings.Repeat("f", 32)
	b, e := checkpointAssigned(machines.CheckpointOperation{ID: c.CheckpointID, NodeID: c.Source.NodeID, State: "discovering", Discovery: d})
	if e != nil || a.key() == b.key() {
		t.Fatal("refreshed challenge poisoned", e)
	}
	a.Suspend = &c
	if a.valid() {
		t.Fatal("mixed phase accepted")
	}
	a = b
	a.SHA256 = strings.Repeat("0", 64)
	if a.valid() {
		t.Fatal("hash mismatch accepted")
	}
}

func TestCheckpointLostHelperReplyUsesHistoricalLookup(t *testing.T) {
	command, result := nodeCheckpointFixture()
	key, e := executiongrant.GenerateKey()
	if e != nil {
		t.Fatal(e)
	}
	signer, e := executiongrant.NewSigner(key)
	if e != nil {
		t.Fatal(e)
	}
	mutations, grants := 0, 0
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/nodes/checkpoints/next":
			json.NewEncoder(w).Encode(map[string]any{"checkpoint": machines.CheckpointOperation{ID: command.CheckpointID, NodeID: command.Source.NodeID, State: "suspending", SuspendCommand: &command}})
		case "/v1/nodes/checkpoints/suspend-authorize":
			grants++
			now := time.Now().UTC()
			g, e := signer.SignCheckpoint(executiongrant.CheckpointSuspendScope, command.SHA256(), command.Source.NodeID, command.Source.NodeGenerationSHA256, command.Source.SuspendOperationID, now, now.Add(30*time.Second))
			if e != nil {
				t.Error(e)
			}
			json.NewEncoder(w).Encode(map[string]any{"grant": g})
		case "/v1/nodes/checkpoints/suspend-complete":
			json.NewEncoder(w).Encode(map[string]any{"checkpoint": machines.CheckpointOperation{ID: command.CheckpointID, NodeID: command.Source.NodeID, State: "suspended", SuspendReceipt: &result}})
		default:
			t.Error(r.URL.Path)
			http.Error(w, "unexpected", 500)
		}
	}))
	runtime := CheckpointRuntime{SuspendLookup: func(context.Context, string, hostruntime.SuspendCommand) (hostruntime.SuspendResult, bool, error) {
		return result, mutations > 0, nil
	}, Suspend: func(context.Context, string, hostruntime.SuspendCommand, executiongrant.Grant) (hostruntime.SuspendResult, error) {
		mutations++
		return hostruntime.SuspendResult{}, errors.New("lost helper reply")
	}}
	c := open()
	c.cfg.HelperSocket = "/fixture"
	c.SetCheckpointRuntime(runtime)
	if e := c.ReconcileCheckpoints(context.Background()); e == nil {
		t.Fatal("lost reply hidden")
	}
	c.Close()
	c = open()
	defer c.Close()
	c.cfg.HelperSocket = "/fixture"
	c.SetCheckpointRuntime(runtime)
	if e := c.ReconcileCheckpoints(context.Background()); e != nil {
		t.Fatal(e)
	}
	if mutations != 1 || grants != 1 {
		t.Fatal("repeated mutation/authority", mutations, grants)
	}
}

func TestCheckpointCleanupHistoricalReceiptNeedsNoFreshGrant(t *testing.T) {
	s, _ := nodeCheckpointFixture()
	c := hostruntime.CheckpointCleanupCommand{Version: 1, OperationID: strings.Repeat("e", 32), MachineID: s.Source.MachineID, NodeID: s.Source.NodeID, NodeGenerationSHA256: s.Source.NodeGenerationSHA256, StartOperationID: s.Source.StartOperationID, StartCommandSHA256: s.Source.StartCommandSHA256, DiskOwnerOperationID: s.Source.DiskOwnerOperationID, ProfileSHA256: s.Source.ProfileSHA256, Checkpoints: []hostruntime.CheckpointPin{{CheckpointID: s.CheckpointID, ManifestSHA256: strings.Repeat("a", 64)}}}
	// Exercise the maximum valid pin list across helper-result journal and CP ACK.
	c.Checkpoints = nil
	for i := 0; i < 1023; i++ {
		c.Checkpoints = append(c.Checkpoints, hostruntime.CheckpointPin{CheckpointID: fmt.Sprintf("%032x", i), ManifestSHA256: strings.Repeat("a", 64)})
	}
	c.Checkpoints = append(c.Checkpoints, hostruntime.CheckpointPin{CheckpointID: s.CheckpointID, ManifestSHA256: strings.Repeat("a", 64)})
	now := time.Now().UTC()
	result := hostruntime.CheckpointCleanupResult{Version: 1, Command: c, ArtifactsRemoved: true, CompletedAt: now, Deleted: hostruntime.DeleteReceipt{Version: 1, Scope: "persistent_linux_delete", OriginalOperationID: c.StartOperationID, CommandSHA256: c.StartCommandSHA256, DeleteOperationID: c.OperationID, ProfileSHA256: c.ProfileSHA256, DeletedAt: now, RuntimeStopped: true, DisksRemoved: true}}
	if !result.ValidFor(c) {
		t.Fatal("fixture")
	}
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/nodes/checkpoints/next":
			json.NewEncoder(w).Encode(map[string]any{"checkpoint": machines.CheckpointOperation{ID: s.CheckpointID, NodeID: c.NodeID, State: "cleaning", CleanupCommand: &c}})
		case "/v1/nodes/checkpoints/cleanup-complete":
			json.NewEncoder(w).Encode(map[string]any{"checkpoint": machines.CheckpointOperation{ID: s.CheckpointID, NodeID: c.NodeID, State: "deleted", CleanupCommand: &c, CleanupReceipt: &result}})
		default:
			t.Error("historical cleanup requested fresh authority", r.URL.Path)
			http.Error(w, "denied", 403)
		}
	}))
	client := open()
	defer client.Close()
	client.cfg.HelperSocket = "/fixture"
	// Full regular-operation reservation must not consume the dedicated cleanup slot.
	for i := 0; i < 16; i++ {
		command, _ := nodeCheckpointFixture()
		command.CheckpointID = fmt.Sprintf("%032x", i+1)
		pending := checkpointState{Version: 1, Phase: "suspend", CheckpointID: command.CheckpointID, SHA256: command.SHA256(), Suspend: &command, Intent: true}
		if err := client.saveCheckpoint(pending); err != nil {
			t.Fatal(err)
		}
	}
	client.SetCheckpointRuntime(CheckpointRuntime{CleanupLookup: func(context.Context, string, hostruntime.CheckpointCleanupCommand) (hostruntime.CheckpointCleanupResult, bool, error) {
		return result, true, nil
	}})
	if e := client.ReconcileCheckpoints(context.Background()); e != nil {
		t.Fatal(e)
	}
	records, e := client.readCheckpoints()
	if e != nil || len(records) != 17 {
		t.Fatal("maximum journal reread", e)
	}
	for _, record := range records {
		if record.Phase != "cleanup" {
			if record.Completed || !record.Intent {
				t.Fatal("pending changed")
			}
			continue
		}
		raw, _ := json.Marshal(record)
		if len(raw) <= 256<<10 || !record.Completed {
			t.Fatal("maximum duplicated receipt not exercised", len(raw))
		}
	}

}

func TestCheckpointJournalBoundDoesNotEnlargeOtherInboxes(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "state.json")
	raw := make([]byte, checkpointWireLimit+1)
	if e := os.WriteFile(path, raw, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := readCheckpointState(path); e == nil {
		t.Fatal("oversized checkpoint accepted")
	}
	if e := os.WriteFile(path, raw[:70000], 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := readFileState(path); e == nil {
		t.Fatal("legacy bound enlarged")
	}
	if _, e := readCheckpointState(path); e != nil {
		t.Fatal(e)
	}
}

func TestCheckpointFailedCompletionStillReconcilesDistinctCleanup(t *testing.T) {
	suspend, suspended := nodeCheckpointFixture()
	command := hostruntime.CheckpointCleanupCommand{Version: 1, OperationID: strings.Repeat("e", 32), MachineID: suspend.Source.MachineID, NodeID: suspend.Source.NodeID, NodeGenerationSHA256: suspend.Source.NodeGenerationSHA256, StartOperationID: suspend.Source.StartOperationID, StartCommandSHA256: suspend.Source.StartCommandSHA256, DiskOwnerOperationID: suspend.Source.DiskOwnerOperationID, ProfileSHA256: suspend.Source.ProfileSHA256, Checkpoints: []hostruntime.CheckpointPin{{CheckpointID: suspend.CheckpointID, ManifestSHA256: suspended.Manifest.SHA256()}}}
	now := time.Now().UTC()
	result := hostruntime.CheckpointCleanupResult{Version: 1, Command: command, ArtifactsRemoved: true, CompletedAt: now, Deleted: hostruntime.DeleteReceipt{Version: 1, Scope: "persistent_linux_delete", OriginalOperationID: command.StartOperationID, CommandSHA256: command.StartCommandSHA256, DeleteOperationID: command.OperationID, ProfileSHA256: command.ProfileSHA256, DeletedAt: now, RuntimeStopped: true, DisksRemoved: true}}
	failed, cleaned, lookups := 0, 0, 0
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/nodes/checkpoints/suspend-complete":
			failed++
			http.Error(w, "retained failed ACK", 503)
		case "/v1/nodes/checkpoints/next":
			json.NewEncoder(w).Encode(map[string]any{"checkpoint": machines.CheckpointOperation{ID: suspend.CheckpointID, NodeID: command.NodeID, State: "cleaning", CleanupCommand: &command}})
		case "/v1/nodes/checkpoints/cleanup-complete":
			cleaned++
			json.NewEncoder(w).Encode(map[string]any{"checkpoint": machines.CheckpointOperation{ID: suspend.CheckpointID, NodeID: command.NodeID, State: "deleted", CleanupReceipt: &result}})
		default:
			t.Errorf("unexpected mutation/authority %s", r.URL.Path)
			http.Error(w, "denied", 403)
		}
	}))
	c := open()
	defer c.Close()
	c.cfg.HelperSocket = "/fixture"
	pending := checkpointState{Version: 1, Phase: "suspend", CheckpointID: suspend.CheckpointID, SHA256: suspend.SHA256(), Suspend: &suspend, Intent: true, SuspendResult: &suspended}
	if err := c.saveCheckpoint(pending); err != nil {
		t.Fatal(err)
	}
	c.SetCheckpointRuntime(CheckpointRuntime{CleanupLookup: func(context.Context, string, hostruntime.CheckpointCleanupCommand) (hostruntime.CheckpointCleanupResult, bool, error) {
		lookups++
		return result, true, nil
	}})
	if err := c.ReconcileCheckpoints(context.Background()); err == nil {
		t.Fatal("original failed ACK hidden")
	}
	if failed != 1 || cleaned != 1 || lookups != 1 {
		t.Fatal(failed, cleaned, lookups)
	}
	records, err := c.readCheckpoints()
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 2 || !sameCheckpointJSON(records[pending.key()], pending) {
		t.Fatal("pending evidence changed")
	}
	for _, s := range records {
		if s.Phase == "cleanup" && !s.Completed {
			t.Fatal("cleanup not durably acknowledged")
		}
	}
}
