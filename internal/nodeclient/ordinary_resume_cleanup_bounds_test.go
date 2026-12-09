package nodeclient

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

func TestOrdinaryCleanupMaximumHistoryJournalAndWire(t *testing.T) {
	command := ordinaryCleanupNodeFixture(t)
	for i := 1; i < 1024; i++ {
		command.Checkpoints = append(command.Checkpoints, hostruntime.CheckpointPin{CheckpointID: fmt.Sprintf("%032x", i), ManifestSHA256: strings.Repeat("a", 64)})
	}
	sort.Slice(command.Checkpoints, func(i, j int) bool { return command.Checkpoints[i].CheckpointID < command.Checkpoints[j].CheckpointID })
	if !command.Valid() {
		t.Fatal("maximum command")
	}
	now := time.Now().UTC()
	q := hostruntime.OrdinaryResumeCleanupPreparationRequest{Version: 1, Command: command, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	p := ordinaryCleanupNodePreparation(q)
	execution := hostruntime.OrdinaryResumeCleanupExecution{Command: command, Preparation: p}
	result := ordinaryCleanupNodeResult(execution)
	if !execution.AcceptsResult(result) {
		t.Fatal("maximum result")
	}
	response := map[string]any{"cleanup": map[string]any{"command": command, "result": result}}
	body, _ := json.Marshal(response)
	if len(body) <= 128<<10 {
		t.Fatal("maximum response too small to exercise transport", len(body))
	}
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { json.NewEncoder(w).Encode(response) }))
	client := open()
	defer client.Close()
	var received json.RawMessage
	if err := client.checkpointPost(context.Background(), "/v1/nodes/checkpoints/ordinary-resume-cleanup-next", map[string]string{"operation_id": command.OperationID, "command_sha256": command.SHA256()}, &received); err != nil {
		t.Fatal("maximum wire response", err)
	}
	state := checkpointState{Version: 1, Phase: "ordinary-resume-cleanup", CheckpointID: command.Disposal.Command.Recovery.Command.Resume.Manifest.CheckpointID, SHA256: command.SHA256(), Intent: true, OrdinaryResumeCleanup: &ordinaryResumeCleanupState{Command: command, Request: &q, Preparation: &p, ExecutionIntent: true}}
	for i := 0; i < 16; i++ {
		prior := p
		prior.SessionID = fmt.Sprintf("%032x", 10000+i)
		state.OrdinaryResumeCleanup.PriorPreparations = append(state.OrdinaryResumeCleanup.PriorPreparations, prior)
	}
	if err := client.saveCheckpoint(state); err != nil {
		t.Fatal("maximum prepared journal", err)
	}
	if err := client.ordinaryCleanupJournalCapacity(state, execution); err != nil {
		t.Fatal("terminal capacity refused maximum history", err)
	}
	state.OrdinaryResumeCleanup.Result = &result
	state.Completed = true
	if err := client.saveCheckpoint(state); err != nil {
		t.Fatal("maximum completed journal", err)
	}
	records, err := client.readCheckpointInventoryMode(false, false)
	if err != nil || !records[state.key()].Completed {
		t.Fatal("maximum journal readback", err)
	}
	state.OrdinaryResumeCleanup.PriorPreparations = append(state.OrdinaryResumeCleanup.PriorPreparations, p)
	if state.valid() {
		t.Fatal("unbounded repair history")
	}
	if checkpointStateWireLimit("ordinary-resume-disposal") != checkpointWireLimit {
		t.Fatal("unrelated journal bound widened")
	}
}
