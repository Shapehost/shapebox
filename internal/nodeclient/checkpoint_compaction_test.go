package nodeclient

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

func TestCheckpointCompactsMoreThanLifetimeLimitAndPreservesPending(t *testing.T) {
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/nodes/checkpoints/next" {
			t.Errorf("unexpected request %s", r.URL.Path)
		}
		json.NewEncoder(w).Encode(map[string]any{"checkpoint": nil})
	}))
	c := open()
	defer c.Close()
	c.cfg.HelperSocket = "/fixture"
	dir := filepath.Join(c.cfg.StateDirectory, "checkpoints")
	if err := c.ensureCommandInbox(dir); err != nil {
		t.Fatal(err)
	}
	var pending checkpointState
	for i := 0; i < 1026; i++ {
		command, result := nodeCheckpointFixture()
		command.CheckpointID = fmt.Sprintf("%032x", i+1)
		result.Command = command
		result.Manifest.CheckpointID = command.CheckpointID
		result.Manifest.Source = command.ManifestSource()
		s := checkpointState{Version: 1, Phase: "suspend", CheckpointID: command.CheckpointID, SHA256: command.SHA256(), Suspend: &command, Intent: true, SuspendResult: &result, Completed: i < 1025}
		if i == 1025 {
			s.SuspendResult = nil
			pending = s
		}
		if !s.valid() {
			t.Fatal("invalid fixture")
		}
		raw, _ := json.Marshal(s)
		if err := os.WriteFile(filepath.Join(dir, s.key()+".json"), raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.ReconcileCheckpoints(context.Background()); err != nil {
		t.Fatal(err)
	}
	records, err := c.readCheckpoints()
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 || !sameCheckpointJSON(records[pending.key()], pending) {
		t.Fatal("pending intent lost or completed records retained")
	}
	// Reopening after compaction preserves the unresolved operation exactly.
	c.Close()
	c = open()
	defer c.Close()
	records, err = c.readCheckpoints()
	if err != nil || len(records) != 1 || !sameCheckpointJSON(records[pending.key()], pending) {
		t.Fatal("reopen changed pending journal", err)
	}
}

func TestCheckpointCompactionRefusesChangedRecord(t *testing.T) {
	open, _ := commandClientFixture(t, http.NotFoundHandler())
	c := open()
	defer c.Close()
	command, result := nodeCheckpointFixture()
	s := checkpointState{Version: 1, Phase: "suspend", CheckpointID: command.CheckpointID, SHA256: command.SHA256(), Suspend: &command, Intent: true, SuspendResult: &result, Completed: true}
	if err := c.saveCheckpoint(s); err != nil {
		t.Fatal(err)
	}
	actual := s
	actual.Completed = false
	if err := c.saveCheckpoint(actual); err != nil {
		t.Fatal(err)
	}
	records := map[string]checkpointState{s.key(): s}
	if err := c.compactCheckpointRecords(records, func(checkpointState) bool { return true }); err == nil {
		t.Fatal("changed record deleted")
	}
	if _, err := os.Stat(filepath.Join(c.cfg.StateDirectory, "checkpoints", s.key()+".json")); err != nil {
		t.Fatal(err)
	}
}
