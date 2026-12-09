package nodeclient

import (
	"context"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func retirementNodeFixture(t *testing.T) checkpointState {
	_, abort, _ := nodeAbortFixture(t)
	identity := abort.Resume.ResumeIdentity()
	c := hostruntime.CheckpointResumeRetirementCommand{Version: 1, OperationID: strings.Repeat("e", 32), HistoricalHelperSHA256: strings.Repeat("1", 64), HistoricalProvenanceSHA256: strings.Repeat("2", 64), Resume: abort.Resume, ExpectedOwnership: checkpoint.Ownership{Version: 1, Revision: 2, Phase: "resume_claimed", CheckpointID: abort.Resume.Manifest.CheckpointID, ManifestSHA256: abort.Resume.ManifestSHA256, SourceExit: &abort.Refusal.SourceExit, Resume: &identity}, IssuedAt: time.Now().UTC()}
	s := checkpointState{Version: 1, Phase: "resume-retirement", CheckpointID: c.Resume.Manifest.CheckpointID, SHA256: c.SHA256(), ResumeRetirement: &resumeRetirementState{Command: c}}
	if !s.valid() {
		t.Fatal("invalid retirement fixture")
	}
	return s
}
func TestResumeRetirementJournalBindingsAndRestart(t *testing.T) {
	s := retirementNodeFixture(t)
	now := time.Now().UTC()
	c := s.ResumeRetirement.Command
	request := hostruntime.CheckpointResumeRetirementPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	prep := hostruntime.CheckpointResumeRetirementPreparation{Version: 1, CommandSHA256: c.SHA256(), RequestSHA256: request.SHA256(), SessionID: strings.Repeat("b", 32), InventorySHA256: strings.Repeat("a", 64), PreparedAt: now, ExpiresAt: request.ExpiresAt}
	s.ResumeRetirement.Request = &request
	s.ResumeRetirement.Preparation = &prep
	s.ResumeRetirement.ExecutionIntent = true
	s.Intent = true
	if !s.valid() {
		t.Fatal("valid execution intent rejected")
	}
	open, _ := commandClientFixture(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("journal used network") }))
	client := open()
	if err := client.saveCheckpoint(s); err != nil {
		t.Fatal(err)
	}
	client.Close()
	client = open()
	defer client.Close()
	records, err := client.readCheckpoints()
	if err != nil {
		t.Fatal(err)
	}
	loaded, ok := records[s.key()]
	if !ok || !loaded.ResumeRetirement.ExecutionIntent || loaded.ResumeRetirement.Preparation.InventorySHA256 != prep.InventorySHA256 {
		t.Fatal("restart lost mutation identity")
	}
	for _, mutation := range []string{"mixed_phase", "foreign_request", "foreign_preparation", "missing_request", "intent_without_preparation", "completed_without_receipt"} {
		t.Run(mutation, func(t *testing.T) {
			v := s
			r := *s.ResumeRetirement
			v.ResumeRetirement = &r
			switch mutation {
			case "mixed_phase":
				v.Abort = &hostruntime.CheckpointAbortCommand{}
			case "foreign_request":
				q := request
				q.Command.OperationID = strings.Repeat("f", 32)
				r.Request = &q
			case "foreign_preparation":
				p := prep
				p.RequestSHA256 = strings.Repeat("f", 64)
				r.Preparation = &p
			case "missing_request":
				r.Request = nil
			case "intent_without_preparation":
				r.Preparation = nil
			case "completed_without_receipt":
				v.Completed = true
			}
			if v.valid() {
				t.Fatal("invalid journal accepted")
			}
		})
	}
}

func TestResumeRetirementLostCompletionDoesNotRepeatHelperMutation(t *testing.T) {
	s := retirementNodeFixture(t)
	q := s.ResumeRetirement.Command
	now := time.Now().UTC()
	request := hostruntime.CheckpointResumeRetirementPreparationRequest{Version: 1, Command: q, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	prep := hostruntime.CheckpointResumeRetirementPreparation{Version: 1, CommandSHA256: q.SHA256(), RequestSHA256: request.SHA256(), SessionID: strings.Repeat("b", 32), InventorySHA256: strings.Repeat("a", 64), PreparedAt: now, ExpiresAt: request.ExpiresAt}
	result := hostruntime.CheckpointResumeRetirementResult{Version: 1, Command: q, FenceSHA256: q.FenceSHA256(), Preparation: prep, QuarantineSHA256: prep.InventorySHA256, RetainedDiskMiB: 64, CompletedAt: now}
	if !result.ValidFor(q) {
		t.Fatal("invalid receipt fixture")
	}
	deliveries, lookups := 0, 0
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/nodes/checkpoints/resume-retirement-complete" {
			t.Error("unexpected authority", r.URL.Path)
			http.Error(w, "denied", 403)
			return
		}
		deliveries++
		if deliveries == 1 {
			http.Error(w, "lost completion", 503)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"checkpoint": machines.CheckpointOperation{ID: s.CheckpointID, NodeID: q.Resume.Manifest.Source.NodeID, ResumeRetirementReceipt: &result}, "replayed": true})
	}))
	client := open()
	client.cfg.HelperSocket = "/fixture"
	client.SetCheckpointRuntime(CheckpointRuntime{ResumeRetirementLookup: func(context.Context, string, hostruntime.CheckpointResumeRetirementCommand) (hostruntime.CheckpointResumeRetirementResult, bool, error) {
		lookups++
		return result, true, nil
	}})
	if err := client.saveCheckpoint(s); err != nil {
		t.Fatal(err)
	}
	if err := client.flushResumeRetirement(context.Background(), s); err == nil {
		t.Fatal("lost delivery hidden")
	}
	client.Close()
	client = open()
	defer client.Close()
	client.cfg.HelperSocket = "/fixture"
	// Deliberately no helper callbacks after reopening: the durable receipt must
	// be sufficient to retry only the control-plane acknowledgement.
	records, err := client.readCheckpoints()
	if err != nil {
		t.Fatal(err)
	}
	loaded := records[s.key()]
	if loaded.ResumeRetirement.Result == nil {
		t.Fatal("receipt not persisted")
	}
	if err = client.flushResumeRetirement(context.Background(), loaded); err != nil {
		t.Fatal(err)
	}
	if deliveries != 2 || lookups != 1 {
		t.Fatal("repeated helper work", deliveries, lookups)
	}
}

func TestResumeRetirementCompletionWaitsForLocalCompaction(t *testing.T) {
	s := retirementNodeFixture(t)
	q := s.ResumeRetirement.Command
	now := time.Now().UTC()
	request := hostruntime.CheckpointResumeRetirementPreparationRequest{Version: 1, Command: q, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	prep := hostruntime.CheckpointResumeRetirementPreparation{Version: 1, CommandSHA256: q.SHA256(), RequestSHA256: request.SHA256(), SessionID: strings.Repeat("b", 32), InventorySHA256: strings.Repeat("a", 64), PreparedAt: now, ExpiresAt: request.ExpiresAt}
	result := hostruntime.CheckpointResumeRetirementResult{Version: 1, Command: q, FenceSHA256: q.FenceSHA256(), Preparation: prep, QuarantineSHA256: prep.InventorySHA256, RetainedDiskMiB: 64, CompletedAt: now}
	s.Intent = true
	s.ResumeRetirement.Result = &result
	var poison string
	deliveries := 0
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/nodes/checkpoints/resume-retirement-complete" {
			t.Error("unexpected helper authority", r.URL.Path)
			http.Error(w, "denied", 403)
			return
		}
		deliveries++
		if deliveries == 1 {
			if err := os.WriteFile(poison, []byte("invalid"), 0600); err != nil {
				t.Error(err)
			}
		}
		json.NewEncoder(w).Encode(map[string]any{"checkpoint": machines.CheckpointOperation{ID: s.CheckpointID, NodeID: q.Resume.Manifest.Source.NodeID, ResumeRetirementReceipt: &result}, "replayed": deliveries > 1})
	}))
	client := open()
	client.cfg.HelperSocket = "/fixture"
	poison = filepath.Join(client.cfg.StateDirectory, "checkpoints", "invalid.json")
	command, _ := checkpointLifecycleFixture(t)
	command.CheckpointResume = &q.Resume
	old := checkpointState{Version: 1, Phase: "resume", CheckpointID: s.CheckpointID, SHA256: q.Resume.SHA256(), Resume: &command, Intent: true}
	if err := client.saveCheckpoint(old); err != nil {
		t.Fatal(err)
	}
	if err := client.saveCheckpoint(s); err != nil {
		t.Fatal(err)
	}
	if err := client.flushResumeRetirement(context.Background(), s); err == nil {
		t.Fatal("local inventory failure hidden")
	}
	if err := os.Remove(poison); err != nil {
		t.Fatal(err)
	}
	client.Close()
	client = open()
	defer client.Close()
	client.cfg.HelperSocket = "/fixture"
	records, err := client.readCheckpoints()
	if err != nil {
		t.Fatal(err)
	}
	loaded := records[s.key()]
	if loaded.Completed || loaded.ResumeRetirement.Result == nil {
		t.Fatal("completion persisted before local cleanup")
	}
	if _, ok := records[old.key()]; !ok {
		t.Fatal("failed attempt unexpectedly removed")
	}
	// No helper callbacks: restart must use only the already durable receipt.
	if err := client.flushResumeRetirement(context.Background(), loaded); err != nil {
		t.Fatal(err)
	}
	records, err = client.readCheckpoints()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := records[old.key()]; ok {
		t.Fatal("superseded resume still blocks retry")
	}
	if !records[s.key()].Completed || deliveries != 2 {
		t.Fatal("completion not durably retried", deliveries)
	}
}
