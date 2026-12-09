package nodeclient

import (
	"context"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"net/http"
	"strings"
	"testing"
	"time"
)

func nodeCollectionFixture(t *testing.T) (hostruntime.CheckpointCollectCommand, hostruntime.CheckpointCollectResult) {
	_, r := checkpointLifecycleFixture(t)
	_, target := nodeCheckpointFixture()
	target.Manifest = r.Command.Manifest
	target.Command.Source = target.Manifest.Source
	target.Command.Source.SuspendCommandSHA256 = ""
	target.Command.IssuedAt = target.Manifest.CreatedAt
	target.SourceExit.Runtime.OperationID = target.Manifest.Source.StartOperationID
	target.SourceExit.Runtime.CommandSHA256 = target.Manifest.Source.StartCommandSHA256
	target.SourceExit.ExitedAt = target.Manifest.CreatedAt
	target.CompletedAt = target.Manifest.CreatedAt
	target.Manifest.Source = target.Command.ManifestSource()
	r.Command.Manifest = target.Manifest
	r.Command.ManifestSHA256 = target.Manifest.SHA256()
	r.Status.CommandSHA256 = r.Command.SHA256()
	r.Runtime.CommandSHA256 = r.Command.SHA256()
	next := target.Command
	next.CheckpointID = strings.Repeat("8", 32)
	next.Source.StartOperationID = r.Command.Identity.OperationID
	next.Source.StartCommandSHA256 = r.Command.SHA256()
	next.Source.Generation = r.Command.Identity.MachineGeneration
	next.Source.AssignmentID = r.Command.Identity.AssignmentID
	next.Source.AssignmentEpoch = r.Command.Identity.AssignmentEpoch
	next.Source.SuspendOperationID = strings.Repeat("9", 32)
	next.IssuedAt = r.CompletedAt.Add(time.Second)
	m := target.Manifest
	m.CheckpointID = next.CheckpointID
	m.Source = next.ManifestSource()
	m.CreatedAt = next.IssuedAt
	successor := hostruntime.SuspendResult{Version: 1, Command: next, Manifest: m, SourceExit: checkpoint.ExitProof{Runtime: r.Runtime, ReceiptSHA256: strings.Repeat("a", 64), ExitedAt: next.IssuedAt}, CompletedAt: next.IssuedAt}
	command := hostruntime.CheckpointCollectCommand{Version: 1, OperationID: strings.Repeat("e", 32), MachineID: m.Source.MachineID, NodeID: m.Source.NodeID, NodeGenerationSHA256: m.Source.NodeGenerationSHA256, DiskOwnerOperationID: m.Source.DiskOwnerOperationID, ProfileSHA256: m.Source.ProfileSHA256, Target: target, Resume: r, Successor: successor}
	identity := r.Command.ResumeIdentity()
	when := next.IssuedAt.Add(time.Second)
	receipt := hostruntime.CheckpointCollectResult{Version: 1, Command: command, Collection: checkpoint.CollectionReceipt{Version: 1, Manifest: target.Manifest, Ownership: checkpoint.Ownership{Version: 1, CheckpointID: target.Manifest.CheckpointID, ManifestSHA256: target.Manifest.SHA256(), Phase: "retired", Revision: 5, SourceExit: &target.SourceExit, Resume: &identity, Runtime: &r.Runtime, ResumeExit: &successor.SourceExit}, CollectedAt: when}, CompletedAt: when, ArtifactsRemoved: true, BackingRemoved: true}
	if !receipt.ValidFor(command) {
		t.Fatalf("invalid collection fixture target=%v command=%v result=%v", target.ValidFor(target.Command), command.Valid(), receipt.ValidFor(command))
	}
	return command, receipt
}

func TestCheckpointCollectLostACKReopensWithoutMutation(t *testing.T) {
	command, result := nodeCollectionFixture(t)
	acks, lookups := 0, 0
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/nodes/checkpoints/next":
			json.NewEncoder(w).Encode(map[string]any{"checkpoint": machines.CheckpointOperation{ID: command.Target.Manifest.CheckpointID, NodeID: command.NodeID, State: "collecting", CollectCommand: &command}})
		case "/v1/nodes/checkpoints/collect-complete":
			acks++
			if acks == 1 {
				http.Error(w, "lost ack", 503)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"checkpoint": machines.CheckpointOperation{ID: command.Target.Manifest.CheckpointID, NodeID: command.NodeID, State: "retired", CollectCommand: &command, CollectReceipt: &result}})
		default:
			t.Error("unexpected authority or mutation", r.URL.Path)
			http.Error(w, "denied", 403)
		}
	}))
	c := open()
	c.cfg.HelperSocket = "/fixture"
	c.SetCheckpointRuntime(CheckpointRuntime{CollectLookup: func(context.Context, string, hostruntime.CheckpointCollectCommand) (hostruntime.CheckpointCollectResult, bool, error) {
		lookups++
		return result, true, nil
	}})
	if e := c.ReconcileCheckpoints(context.Background()); e == nil {
		t.Fatal("lost ACK hidden")
	}
	c.Close()
	c = open()
	defer c.Close()
	c.cfg.HelperSocket = "/fixture"
	if e := c.ReconcileCheckpoints(context.Background()); e != nil {
		t.Fatal(e)
	}
	if acks != 2 || lookups != 1 {
		t.Fatal(acks, lookups)
	}
	records, e := c.readCheckpoints()
	if e != nil || len(records) != 1 {
		t.Fatal(e)
	}
	for _, r := range records {
		if !r.Completed || r.CollectResult == nil {
			t.Fatal("missing durable acknowledgement")
		}
	}
}

func TestCheckpointCollectJournalRejectsMixedPhaseAndIdentity(t *testing.T) {
	c, r := nodeCollectionFixture(t)
	s := checkpointState{Version: 1, Phase: "collect", CheckpointID: c.Target.Manifest.CheckpointID, SHA256: c.SHA256(), Collect: &c, CollectResult: &r, Intent: true}
	if !s.valid() {
		t.Fatal("fixture")
	}
	bad := s
	bad.CheckpointID = c.Successor.Manifest.CheckpointID
	if bad.valid() {
		t.Fatal("wrong checkpoint accepted")
	}
	bad = s
	bad.Phase = "cleanup"
	if bad.valid() {
		t.Fatal("mixed phase accepted")
	}
	bad = s
	bad.Suspend = &c.Target.Command
	if bad.valid() {
		t.Fatal("mixed mutation accepted")
	}
}
