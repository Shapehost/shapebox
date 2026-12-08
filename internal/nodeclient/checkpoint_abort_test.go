package nodeclient

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"net/http"
	"strings"
	"testing"
	"time"
)

func nodeAbortFixture(t *testing.T) (machines.Command, hostruntime.CheckpointAbortCommand, hostruntime.CheckpointAbortResult) {
	t.Helper()
	command, _ := checkpointLifecycleFixture(t)
	r := *command.CheckpointResume
	now := time.Now().UTC()
	q := hostruntime.CheckpointResumeRefusalProbe{Version: 1, ChallengeID: strings.Repeat("f", 32), Resume: r, IssuedAt: now, ExpiresAt: now.Add(30 * time.Second)}
	compat := r.CurrentCompatibility
	compat.CPUFingerprintSHA256 = strings.Repeat("f", 64)
	source := r.Manifest.Source
	exit := checkpoint.ExitProof{Runtime: checkpoint.RuntimeIdentity{OperationID: source.StartOperationID, CommandSHA256: source.StartCommandSHA256, HostBootID: compat.HostBootID, PID: 100, StartTicks: 1, CgroupDevice: 1, CgroupInode: 1}, ReceiptSHA256: strings.Repeat("a", 64), ExitedAt: r.Manifest.CreatedAt}
	refusal := hostruntime.CheckpointResumeRefusalResult{Version: 1, Probe: q, RequestSHA256: q.SHA256(), CurrentCompatibility: compat, SourceExit: exit, OwnershipRevision: 1, ObservedAt: now, Classification: hostruntime.CheckpointResumeRefusalClassification}
	c := hostruntime.CheckpointAbortCommand{Version: 1, OperationID: strings.Repeat("e", 32), Resume: r, Refusal: refusal, IssuedAt: now}
	result := hostruntime.CheckpointAbortResult{Version: 1, Command: c, FenceSHA256: c.FenceSHA256(), SourceExit: exit, OwnershipRevision: 1, CompletedAt: now}
	if !c.Valid() || !result.ValidFor(c) {
		t.Fatal("invalid abort fixture")
	}
	return command, c, result
}
func TestCheckpointAbortLostCompletionReplaysWithoutMutation(t *testing.T) {
	command, abort, result := nodeAbortFixture(t)
	calls, lookups := 0, 0
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/nodes/checkpoints/next":
			json.NewEncoder(w).Encode(map[string]any{"checkpoint": machines.CheckpointOperation{ID: abort.Resume.Manifest.CheckpointID, NodeID: command.NodeID, State: "aborting", ResumeCommand: &command, AbortCommand: &abort}})
		case "/v1/nodes/checkpoints/abort-complete":
			calls++
			if calls == 1 {
				http.Error(w, "lost", 503)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"checkpoint": machines.CheckpointOperation{ID: abort.Resume.Manifest.CheckpointID, NodeID: command.NodeID, State: "aborted", AbortReceipt: &result}})
		default:
			t.Error("unexpected request", r.URL.Path)
			http.Error(w, "unexpected", 403)
		}
	}))
	c := open()
	c.cfg.HelperSocket = "/fixture"
	old := checkpointState{Version: 1, Phase: "resume", CheckpointID: abort.Resume.Manifest.CheckpointID, SHA256: command.CheckpointResume.SHA256(), Resume: &command, Intent: true}
	if e := c.saveCheckpoint(old); e != nil {
		t.Fatal(e)
	}
	c.SetCheckpointRuntime(CheckpointRuntime{AbortLookup: func(context.Context, string, hostruntime.CheckpointAbortCommand) (hostruntime.CheckpointAbortResult, bool, error) {
		lookups++
		return result, true, nil
	}, ResumeLookup: func(context.Context, string, machines.Command) (hostruntime.ResumeResult, bool, error) {
		t.Error("fenced attempt inspected as launch")
		return hostruntime.ResumeResult{}, false, nil
	}})
	if e := c.ReconcileCheckpoints(context.Background()); e == nil {
		t.Fatal("lost response hidden")
	}
	c.Close()
	c = open()
	defer c.Close()
	c.cfg.HelperSocket = "/fixture"
	c.SetCheckpointRuntime(CheckpointRuntime{AbortLookup: func(context.Context, string, hostruntime.CheckpointAbortCommand) (hostruntime.CheckpointAbortResult, bool, error) {
		t.Error("durable result relooked up")
		return hostruntime.CheckpointAbortResult{}, false, errors.New("unexpected")
	}})
	if e := c.ReconcileCheckpoints(context.Background()); e != nil {
		t.Fatal(e)
	}
	records, e := c.readCheckpoints()
	if e != nil {
		t.Fatal(e)
	}
	if _, ok := records[old.key()]; ok {
		t.Fatal("fenced resume intent retained")
	}
	if calls != 2 || lookups != 1 {
		t.Fatal(calls, lookups)
	}
}
func TestCheckpointAbortRejectsMixedResumeIdentity(t *testing.T) {
	c, a, r := nodeAbortFixture(t)
	s, e := checkpointAssigned(machines.CheckpointOperation{ID: a.Resume.Manifest.CheckpointID, NodeID: c.NodeID, State: "aborting", ResumeCommand: &c, AbortCommand: &a})
	if e != nil {
		t.Fatal(e)
	}
	s.Intent = true
	s.AbortResult = &r
	if !s.valid() {
		t.Fatal("valid receipt rejected")
	}
	s.ResumeResult = &hostruntime.ResumeResult{}
	if s.valid() {
		t.Fatal("mixed launch/fence accepted")
	}
}
