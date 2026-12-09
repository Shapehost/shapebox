package nodeclient

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestfile"
	"github.com/shapehost/shapebox/internal/machines"
)

func nodeFileCommand() guestfile.Command {
	now := time.Now().UTC()
	start := testAssignedCommand()
	return guestfile.Command{Version: 1, FileID: strings.Repeat("a", 32), ProjectID: strings.Repeat("b", 32), MachineID: start.MachineID, AssignmentID: start.AssignmentID, StartOperationID: start.OperationID, StartCommandSHA256: start.SHA256(), NodeID: start.NodeID, NodeGenerationSHA256: start.NodeGeneration, MachineGeneration: 1, AssignmentEpoch: 1, Action: guestfile.ActionGet, Name: "private-file-name", TimeoutMS: 30000, IssuedAt: now, ExpiresAt: now.Add(guestfile.CommandLifetime)}
}
func nodeFileResult(c guestfile.Command) guestfile.Result {
	hash, _ := c.SHA256()
	data := []byte(strings.Repeat("x", guestfile.MaxFileBytes))
	size := len(data)
	content := guestfile.ContentHash(data)
	if c.Action == guestfile.ActionPut {
		data = nil
		size = c.Size
		content = c.ContentSHA256
	}
	return guestfile.Result{Version: 1, FileID: c.FileID, CommandSHA256: hash, Status: "completed", Size: size, ContentSHA256: content, Data: data, StartedAt: c.IssuedAt, CompletedAt: c.IssuedAt.Add(time.Millisecond)}
}
func nodeFileGrant(t *testing.T, c guestfile.Command) executiongrant.Grant {
	t.Helper()
	key, e := executiongrant.GenerateKey()
	if e != nil {
		t.Fatal(e)
	}
	signer, e := executiongrant.NewSigner(key)
	if e != nil {
		t.Fatal(e)
	}
	hash, _ := c.SHA256()
	grant, e := signer.SignFile(hash, c.NodeID, c.NodeGenerationSHA256, c.StartOperationID, c.FileID, time.Now().UTC())
	if e != nil {
		t.Fatal(e)
	}
	return grant
}
func nodeFileReceipt(c guestfile.Command, r guestfile.Result) machines.FileCompletion {
	hash, _ := c.SHA256()
	return machines.FileCompletion{FileID: c.FileID, CommandSHA256: hash, ResultSHA256: fileResultHash(r), ReceivedAt: time.Now().UTC()}
}
func TestFileSavedResultDrainsAfterLostAckWithoutFreshGrant(t *testing.T) {
	command := nodeFileCommand()
	grant := nodeFileGrant(t, command)
	result := nodeFileResult(command)
	receipt := nodeFileReceipt(command, result)
	var grants, acks, helpers atomic.Int32
	var dir string
	open, stateDir := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/nodes/files/next":
			if acks.Load() > 0 {
				json.NewEncoder(w).Encode(map[string]any{"command": nil})
			} else {
				json.NewEncoder(w).Encode(map[string]any{"command": command})
			}
		case "/v1/nodes/files/authorize":
			raw, e := readFileState(filepath.Join(dir, "guest-files", command.FileID+".json"))
			var received fileState
			if e != nil || json.Unmarshal(raw, &received) != nil || received.Command == nil || received.Intent {
				t.Error("authorization preceded durable received command")
			}
			if grants.Add(1) > 1 {
				http.Error(w, "stopped", 409)
				return
			}
			json.NewEncoder(w).Encode(grant)
		case "/v1/nodes/files/complete":
			var body struct {
				Command guestfile.Command `json:"command"`
				Result  guestfile.Result  `json:"result"`
			}
			if json.NewDecoder(r.Body).Decode(&body) != nil || body.Result.ValidateFor(body.Command) != nil {
				t.Error("bad completion body")
				http.Error(w, "bad", 400)
				return
			}
			raw, e := readFileState(filepath.Join(dir, "guest-files", command.FileID+".json"))
			var state fileState
			if e != nil || json.Unmarshal(raw, &state) != nil || state.Result == nil {
				t.Error("completion before durable result")
			}
			if acks.Add(1) == 1 {
				http.Error(w, "accepted but reply lost", 503)
				return
			}
			json.NewEncoder(w).Encode(receipt)
		default:
			http.NotFound(w, r)
		}
	}))
	dir = stateDir
	c := open()
	c.SetRuntimeFile(func(ctx context.Context, socket string, cmd guestfile.Command, g executiongrant.Grant) (guestfile.Result, error) {
		helpers.Add(1)
		raw, e := readFileState(filepath.Join(dir, "guest-files", cmd.FileID+".json"))
		var s fileState
		if e != nil || json.Unmarshal(raw, &s) != nil || !s.Intent {
			t.Error("helper preceded durable intent")
		}
		return result, nil
	})
	if e := c.ReconcileFile(context.Background()); e == nil {
		t.Fatal("lost acknowledgement not retained")
	}
	c.Close()
	c = open()
	defer c.Close()
	c.SetRuntimeFile(func(context.Context, string, guestfile.Command, executiongrant.Grant) (guestfile.Result, error) {
		t.Error("saved result reran helper")
		return guestfile.Result{}, errors.New("unexpected")
	})
	if e := c.ReconcileFile(context.Background()); e != nil {
		t.Fatal(e)
	}
	if grants.Load() != 1 || helpers.Load() != 1 || acks.Load() != 2 {
		t.Fatal(grants.Load(), helpers.Load(), acks.Load())
	}
	raw, e := readFileState(filepath.Join(dir, "guest-files", command.FileID+".json"))
	var stored fileState
	if e != nil || json.Unmarshal(raw, &stored) != nil || !stored.Retired || stored.Completion == nil || stored.Command != nil || stored.Result != nil {
		t.Fatal("receipt/tombstone not durable", e)
	}
	if strings.Contains(string(raw), "private-file-name") {
		t.Fatal("acknowledged private command retained")
	}
}
func TestFileLostHelperReplyNeverReauthorizesOrResends(t *testing.T) {
	for _, denied := range []bool{false, true} {
		t.Run(map[bool]string{false: "recovery", true: "revoked"}[denied], func(t *testing.T) {
			command := nodeFileCommand()
			grant := nodeFileGrant(t, command)
			var grants, helpers, acks atomic.Int32
			terminalResults := make(chan guestfile.Result, 1)
			open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v1/nodes/files/next":
					if acks.Load() > 0 {
						json.NewEncoder(w).Encode(map[string]any{"command": nil})
					} else {
						json.NewEncoder(w).Encode(map[string]any{"command": command})
					}
				case "/v1/nodes/files/authorize":
					count := grants.Add(1)
					if denied && count > 1 {
						http.Error(w, "forbidden", 403)
						return
					}
					json.NewEncoder(w).Encode(grant)
				case "/v1/nodes/files/complete":
					var body struct {
						Command guestfile.Command `json:"command"`
						Result  guestfile.Result  `json:"result"`
					}
					if json.NewDecoder(r.Body).Decode(&body) != nil {
						t.Error("bad request")
						return
					}
					terminalResults <- body.Result
					acks.Add(1)
					json.NewEncoder(w).Encode(nodeFileReceipt(body.Command, body.Result))
				default:
					http.NotFound(w, r)
				}
			}))
			c := open()
			defer func() { c.Close() }()
			callback := func(ctx context.Context, socket string, got guestfile.Command, g executiongrant.Grant) (guestfile.Result, error) {
				if got.FileID != command.FileID {
					t.Error("new execution identity")
				}
				if helpers.Add(1) == 1 {
					return guestfile.Result{}, errors.New("reply lost")
				}
				return nodeFileResult(got), nil
			}
			c.SetRuntimeFile(callback)
			if e := c.ReconcileFile(context.Background()); e == nil {
				t.Fatal("lost helper response accepted")
			}
			c.Close()
			c = open()
			c.SetRuntimeFile(callback)
			if e := c.ReconcileFile(context.Background()); e != nil {
				t.Fatal(e)
			}
			terminal := <-terminalResults
			if helpers.Load() != 1 || grants.Load() != 1 || terminal.Status != "unknown" || terminal.ErrorCode != "intent_without_result" || len(terminal.Data) != 0 {
				t.Fatal("interrupted file attempt was resent or reauthorized", helpers.Load(), grants.Load(), terminal.Status)
			}
		})
	}
}
func TestFileHelperDoesNotHoldLifecycleMutexAndWorkerCancels(t *testing.T) {
	command := nodeFileCommand()
	grant := nodeFileGrant(t, command)
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/nodes/files/next":
			json.NewEncoder(w).Encode(map[string]any{"command": command})
		case "/v1/nodes/files/authorize":
			json.NewEncoder(w).Encode(grant)
		default:
			http.NotFound(w, r)
		}
	}))
	c := open()
	defer c.Close()
	entered := make(chan struct{})
	c.SetRuntimeFile(func(ctx context.Context, _ string, _ guestfile.Command, _ executiongrant.Grant) (guestfile.Result, error) {
		close(entered)
		<-ctx.Done()
		return guestfile.Result{}, ctx.Err()
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); c.RunFileWorker(ctx, nil) }()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("helper did not start")
	}
	locked := make(chan struct{})
	go func() { c.mu.Lock(); c.mu.Unlock(); close(locked) }()
	select {
	case <-locked:
	case <-time.After(time.Second):
		t.Fatal("file blocked lifecycle mutex")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("file worker did not join cancellation")
	}
	records, e := c.readFiles(context.Background())
	if e != nil || !records[command.FileID].Intent || records[command.FileID].Result != nil {
		t.Fatal("canceled attempt lost durable uncertainty", e)
	}
}
func TestFileExpiryPurgesPrivatePayloadWithoutDispatch(t *testing.T) {
	open, dir := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/nodes/files/next" {
			t.Error("expired command dispatched or uploaded")
		}
		json.NewEncoder(w).Encode(map[string]any{"command": nil})
	}))
	c := open()
	defer c.Close()
	command := nodeFileCommand()
	command.IssuedAt = command.IssuedAt.Add(-21 * time.Minute)
	command.ExpiresAt = command.ExpiresAt.Add(-21 * time.Minute)
	hash, _ := command.SHA256()
	result := nodeFileResult(command)
	s := fileState{Version: 1, ID: command.FileID, Hash: hash, ExpiresAt: command.ExpiresAt, PrivateUntil: command.ExpiresAt.Add(guestfile.ResultLifetime), Intent: true, Command: &command, Result: &result, ResultHash: fileResultHash(result)}
	if e := c.saveFile(s); e != nil {
		t.Fatal(e)
	}
	if e := c.ReconcileFile(context.Background()); e != nil {
		t.Fatal(e)
	}
	raw, e := readFileState(filepath.Join(dir, "guest-files", command.FileID+".json"))
	var after fileState
	if e != nil || json.Unmarshal(raw, &after) != nil || !after.Retired || after.Command != nil || after.Result != nil || after.Hash != hash {
		t.Fatal(after, e)
	}
	if strings.Contains(string(raw), "private-") {
		t.Fatal("expired private input retained")
	}
}
func TestFileMismatchedAckAndUnsafeInboxFailClosed(t *testing.T) {
	command := nodeFileCommand()
	grant := nodeFileGrant(t, command)
	result := nodeFileResult(command)
	var helpers atomic.Int32
	open, dir := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/nodes/files/next":
			json.NewEncoder(w).Encode(map[string]any{"command": command})
		case "/v1/nodes/files/authorize":
			json.NewEncoder(w).Encode(grant)
		case "/v1/nodes/files/complete":
			receipt := nodeFileReceipt(command, result)
			receipt.ResultSHA256 = strings.Repeat("f", 64)
			json.NewEncoder(w).Encode(receipt)
		}
	}))
	c := open()
	defer c.Close()
	c.SetRuntimeFile(func(context.Context, string, guestfile.Command, executiongrant.Grant) (guestfile.Result, error) {
		helpers.Add(1)
		return result, nil
	})
	for i := 0; i < 2; i++ {
		if e := c.ReconcileFile(context.Background()); e == nil {
			t.Fatal("mismatched ACK accepted")
		}
	}
	if helpers.Load() != 1 {
		t.Fatal("failed ACK reran helper")
	}
	foreign := filepath.Join(dir, "foreign")
	if e := os.WriteFile(foreign, []byte("protected"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink(foreign, filepath.Join(dir, "guest-files", strings.Repeat("c", 32)+".json")); e != nil {
		t.Fatal(e)
	}
	if e := c.ReconcileFile(context.Background()); e == nil {
		t.Fatal("symlink inbox accepted")
	}
	raw, _ := os.ReadFile(foreign)
	if string(raw) != "protected" {
		t.Fatal("foreign file changed")
	}
}
func TestFileReconciliationRequiresHelperSocket(t *testing.T) {
	cfg := Config{FileReconciliation: true}
	if cfg.Validate() == nil {
		t.Fatal("automatic file without helper")
	}
}

func TestFileMaximumUploadStateRetiresPrivateBytes(t *testing.T) {
	open, dir := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("unexpected network request")
		http.Error(w, "unexpected", 500)
	}))
	c := open()
	defer c.Close()
	command := nodeFileCommand()
	command.Action = guestfile.ActionPut
	command.Data = []byte(strings.Repeat("private-upload-", 3000))[:guestfile.MaxFileBytes]
	command.Size = len(command.Data)
	command.ContentSHA256 = guestfile.ContentHash(command.Data)
	hash, _ := command.SHA256()
	result := nodeFileResult(command)
	state := fileState{Version: 1, ID: command.FileID, Hash: hash, ExpiresAt: command.ExpiresAt, PrivateUntil: command.PayloadExpiresAt(), Intent: true, Command: &command, Result: &result, ResultHash: fileResultHash(result)}
	if e := c.saveFile(state); e != nil {
		t.Fatal(e)
	}
	raw, e := readFileState(filepath.Join(dir, "guest-files", command.FileID+".json"))
	if e != nil || len(raw) > 65536 {
		t.Fatal("maximum upload does not fit private journal", e)
	}
	var saved fileState
	if json.Unmarshal(raw, &saved) != nil || saved.Command == nil || len(saved.Command.Data) != guestfile.MaxFileBytes || saved.Result == nil || len(saved.Result.Data) != 0 {
		t.Fatal("upload state did not preserve bounded bytes")
	}
	receipt := nodeFileReceipt(command, result)
	state.Completion = &receipt
	if e = c.saveFile(state); e != nil {
		t.Fatal(e)
	}
	if e = c.flushFile(context.Background(), state); e != nil {
		t.Fatal(e)
	}
	raw, e = readFileState(filepath.Join(dir, "guest-files", command.FileID+".json"))
	if e != nil {
		t.Fatal(e)
	}
	saved = fileState{}
	if json.Unmarshal(raw, &saved) != nil || saved.Command != nil || saved.Result != nil || !saved.Retired || saved.Hash != hash {
		t.Fatal("acknowledged upload bytes retained")
	}
}

func TestFileInvalidHelperResultBecomesUnknownWithoutRedispatch(t *testing.T) {
	command := nodeFileCommand()
	grant := nodeFileGrant(t, command)
	var helpers, grants, acks atomic.Int32
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/nodes/files/next":
			if acks.Load() > 0 {
				json.NewEncoder(w).Encode(map[string]any{"command": nil})
			} else {
				json.NewEncoder(w).Encode(map[string]any{"command": command})
			}
		case "/v1/nodes/files/authorize":
			grants.Add(1)
			json.NewEncoder(w).Encode(grant)
		case "/v1/nodes/files/complete":
			var in struct {
				Command guestfile.Command `json:"command"`
				Result  guestfile.Result  `json:"result"`
			}
			if json.NewDecoder(r.Body).Decode(&in) != nil || in.Result.ValidateFor(command) != nil || in.Result.Status != "unknown" || len(in.Result.Data) != 0 {
				t.Error("malformed helper result escaped durable uncertainty")
			}
			acks.Add(1)
			json.NewEncoder(w).Encode(nodeFileReceipt(command, in.Result))
		default:
			http.NotFound(w, r)
		}
	}))
	c := open()
	defer c.Close()
	c.SetRuntimeFile(func(context.Context, string, guestfile.Command, executiongrant.Grant) (guestfile.Result, error) {
		helpers.Add(1)
		r := nodeFileResult(command)
		r.ContentSHA256 = strings.Repeat("0", 64)
		return r, nil
	})
	if e := c.ReconcileFile(context.Background()); e == nil {
		t.Fatal("invalid helper result accepted")
	}
	if e := c.ReconcileFile(context.Background()); e != nil {
		t.Fatal(e)
	}
	if helpers.Load() != 1 || grants.Load() != 1 || acks.Load() != 1 {
		t.Fatal("invalid result triggered a new attempt")
	}
}

func TestFileSavedInboxDrainsOnePerPassBeforeNewDelivery(t *testing.T) {
	commands := []guestfile.Command{nodeFileCommand(), nodeFileCommand()}
	commands[1].FileID = strings.Repeat("b", 32)
	var acknowledgements, deliveries atomic.Int32
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/nodes/files/complete":
			var body struct {
				Command guestfile.Command `json:"command"`
				Result  guestfile.Result  `json:"result"`
			}
			if json.NewDecoder(r.Body).Decode(&body) != nil {
				t.Error("invalid completion")
				http.Error(w, "invalid", 400)
				return
			}
			acknowledgements.Add(1)
			json.NewEncoder(w).Encode(nodeFileReceipt(body.Command, body.Result))
		case "/v1/nodes/files/next":
			deliveries.Add(1)
			if acknowledgements.Load() != 2 {
				t.Error("fresh delivery preceded saved inbox drain")
			}
			json.NewEncoder(w).Encode(map[string]any{"command": nil})
		default:
			t.Error("saved inbox reauthorized work")
			http.Error(w, "unexpected", 500)
		}
	}))
	c := open()
	defer c.Close()
	c.SetRuntimeFile(func(context.Context, string, guestfile.Command, executiongrant.Grant) (guestfile.Result, error) {
		t.Error("saved result called helper")
		return guestfile.Result{}, errors.New("unexpected")
	})
	for _, command := range commands {
		result := nodeFileResult(command)
		hash, _ := command.SHA256()
		state := fileState{Version: 1, ID: command.FileID, Hash: hash, ExpiresAt: command.ExpiresAt, PrivateUntil: command.PayloadExpiresAt(), Intent: true, Command: &command, Result: &result, ResultHash: fileResultHash(result)}
		if e := c.saveFile(state); e != nil {
			t.Fatal(e)
		}
	}
	if e := c.ReconcileFile(context.Background()); e != nil {
		t.Fatal(e)
	}
	if acknowledgements.Load() != 1 || deliveries.Load() != 0 {
		t.Fatal("first pass exceeded bounded recovery or fetched fresh work")
	}
	if e := c.ReconcileFile(context.Background()); e != nil {
		t.Fatal(e)
	}
	if acknowledgements.Load() != 2 || deliveries.Load() != 1 {
		t.Fatal("second pass did not finish recovery before delivery")
	}
}

func TestFileWithdrawnBeforeSendDoesNotStarveNextCommand(t *testing.T) {
	first := nodeFileCommand()
	second := first
	second.FileID = strings.Repeat("c", 32)
	second.MachineID = strings.Repeat("d", 32)
	grant := nodeFileGrant(t, second)
	var completions, helpers atomic.Int32
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/nodes/files/next":
			if completions.Load() == 0 {
				t.Error("new delivery before refused command acknowledged")
			}
			json.NewEncoder(w).Encode(map[string]any{"command": second})
		case "/v1/nodes/files/authorize":
			var in struct {
				FileID string `json:"file_id"`
			}
			if json.NewDecoder(r.Body).Decode(&in) != nil {
				t.Error("bad authorize body")
			}
			if in.FileID == first.FileID {
				http.Error(w, "requester role revoked", 403)
				return
			}
			json.NewEncoder(w).Encode(grant)
		case "/v1/nodes/files/complete":
			var in struct {
				Command guestfile.Command `json:"command"`
				Result  guestfile.Result  `json:"result"`
			}
			if json.NewDecoder(r.Body).Decode(&in) != nil {
				t.Error("bad completion body")
				return
			}
			if in.Command.FileID == first.FileID && (in.Result.Status != "rejected" || in.Result.ErrorCode != "unauthorized" || len(in.Result.Data) != 0) {
				t.Error("unsent command outcome overstated")
			}
			completions.Add(1)
			json.NewEncoder(w).Encode(nodeFileReceipt(in.Command, in.Result))
		default:
			http.NotFound(w, r)
		}
	}))
	c := open()
	defer c.Close()
	hash, _ := first.SHA256()
	// A crash or outage can leave a delivered command before grant acquisition.
	if e := c.saveFile(fileState{Version: 1, ID: first.FileID, Hash: hash, ExpiresAt: first.ExpiresAt, PrivateUntil: first.ExpiresAt.Add(guestfile.ResultLifetime), Command: &first}); e != nil {
		t.Fatal(e)
	}
	c.SetRuntimeFile(func(_ context.Context, _ string, command guestfile.Command, _ executiongrant.Grant) (guestfile.Result, error) {
		helpers.Add(1)
		if command.FileID != second.FileID {
			t.Error("withdrawn command sent to helper")
		}
		return nodeFileResult(command), nil
	})
	if e := c.ReconcileFile(context.Background()); e != nil {
		t.Fatal(e)
	}
	if completions.Load() != 2 || helpers.Load() != 1 {
		t.Fatal("withdrawn request starved eligible command", completions.Load(), helpers.Load())
	}
	records, e := c.readFiles(context.Background())
	if e != nil || !records[first.FileID].Retired || !records[second.FileID].Retired {
		t.Fatal("terminal outcomes not retained", e)
	}
}

func TestFileCrashTemporaryPayloadIsDiscardedBeforeDispatch(t *testing.T) {
	for _, partial := range []bool{false, true} {
		t.Run(map[bool]string{false: "complete-temp", true: "partial-temp"}[partial], func(t *testing.T) {
			command := nodeFileCommand()
			result := nodeFileResult(command)
			hash, _ := command.SHA256()
			var uploads, helpers atomic.Int32
			var temporary string
			open, dir := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if _, e := os.Lstat(temporary); !os.IsNotExist(e) {
					t.Error("private crash temporary survived until network dispatch")
				}
				switch r.URL.Path {
				case "/v1/nodes/files/complete":
					var in struct {
						Command guestfile.Command `json:"command"`
						Result  guestfile.Result  `json:"result"`
					}
					if e := json.NewDecoder(r.Body).Decode(&in); e != nil || in.Command.FileID != command.FileID || fileResultHash(in.Result) != fileResultHash(result) {
						t.Error("crash temporary replaced canonical result", e)
					}
					uploads.Add(1)
					json.NewEncoder(w).Encode(nodeFileReceipt(command, result))
				case "/v1/nodes/files/next":
					json.NewEncoder(w).Encode(map[string]any{"command": nil})
				default:
					t.Error("crash temporary requested execution authority")
					http.NotFound(w, r)
				}
			}))
			c := open()
			defer func() { c.Close() }()
			c.SetRuntimeFile(func(context.Context, string, guestfile.Command, executiongrant.Grant) (guestfile.Result, error) {
				helpers.Add(1)
				return guestfile.Result{}, errors.New("temporary must never execute")
			})
			state := fileState{Version: 1, ID: command.FileID, Hash: hash, ExpiresAt: command.ExpiresAt, PrivateUntil: command.ExpiresAt.Add(guestfile.ResultLifetime), Intent: true, Command: &command, Result: &result, ResultHash: fileResultHash(result)}
			if e := c.saveFile(state); e != nil {
				t.Fatal(e)
			}
			canonical := filepath.Join(dir, "guest-files", command.FileID+".json")
			before, e := readFileState(canonical)
			if e != nil {
				t.Fatal(e)
			}
			// Simulate a process dying between writing/fsyncing a replacement and its
			// atomic rename. Its bytes are not committed state, even if valid JSON.
			tempState := state
			tempCommand := command
			tempCommand.Name = "private-uncommitted-crash-command"
			tempState.Command = &tempCommand
			raw, e := json.Marshal(tempState)
			if e != nil {
				t.Fatal(e)
			}
			if partial {
				raw = raw[:len(raw)/2]
			}
			temporary = filepath.Join(dir, "guest-files", ".pending-interrupted")
			if e = os.WriteFile(temporary, raw, 0600); e != nil {
				t.Fatal(e)
			}
			c.Close()
			c = open()
			c.SetRuntimeFile(func(context.Context, string, guestfile.Command, executiongrant.Grant) (guestfile.Result, error) {
				helpers.Add(1)
				return guestfile.Result{}, errors.New("temporary must never execute")
			})
			records, e := c.readFiles(context.Background())
			if e != nil || len(records) != 1 || records[command.FileID].ResultHash != state.ResultHash {
				t.Fatal("canonical state changed during recovery", e)
			}
			if _, e = os.Lstat(temporary); !os.IsNotExist(e) {
				t.Fatal("private crash temporary not removed", e)
			}
			after, e := readFileState(canonical)
			if e != nil || string(before) != string(after) {
				t.Fatal("cleanup modified canonical stored result", e)
			}
			if e = c.ReconcileFile(context.Background()); e != nil {
				t.Fatal(e)
			}
			if uploads.Load() != 1 || helpers.Load() != 0 {
				t.Fatal("temporary replayed or canonical result lost", uploads.Load(), helpers.Load())
			}
		})
	}
}

func TestFileUnsafeCrashTemporaryIsPreservedAndBlocksDispatch(t *testing.T) {
	for _, kind := range []string{"symlink", "hardlink", "unsafe-mode"} {
		t.Run(kind, func(t *testing.T) {
			var calls, helpers atomic.Int32
			open, dir := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1); http.Error(w, "unexpected", 500) }))
			c := open()
			defer c.Close()
			c.SetRuntimeFile(func(context.Context, string, guestfile.Command, executiongrant.Grant) (guestfile.Result, error) {
				helpers.Add(1)
				return guestfile.Result{}, errors.New("unsafe temporary must block")
			})
			command := nodeFileCommand()
			result := nodeFileResult(command)
			hash, _ := command.SHA256()
			state := fileState{Version: 1, ID: command.FileID, Hash: hash, ExpiresAt: command.ExpiresAt, PrivateUntil: command.ExpiresAt.Add(guestfile.ResultLifetime), Intent: true, Command: &command, Result: &result, ResultHash: fileResultHash(result)}
			if e := c.saveFile(state); e != nil {
				t.Fatal(e)
			}
			canonical := filepath.Join(dir, "guest-files", command.FileID+".json")
			before, e := readFileState(canonical)
			if e != nil {
				t.Fatal(e)
			}
			foreign := filepath.Join(dir, "unrelated-private-target")
			sentinel := []byte("private crash bytes must not authorize foreign file deletion")
			if e = os.WriteFile(foreign, sentinel, 0600); e != nil {
				t.Fatal(e)
			}
			temporary := filepath.Join(dir, "guest-files", ".pending-untrusted")
			switch kind {
			case "symlink":
				e = os.Symlink(foreign, temporary)
			case "hardlink":
				e = os.Link(foreign, temporary)
			case "unsafe-mode":
				e = os.WriteFile(temporary, sentinel, 0644)
				if e == nil {
					e = os.Chmod(temporary, 0644)
				}
			}
			if e != nil {
				t.Fatal(e)
			}
			if e = c.ReconcileFile(context.Background()); e == nil {
				t.Fatal("unsafe temporary accepted")
			}
			if calls.Load() != 0 || helpers.Load() != 0 {
				t.Fatal("unsafe inbox reached dispatcher", calls.Load(), helpers.Load())
			}
			if _, e = os.Lstat(temporary); e != nil {
				t.Fatal("unsafe temporary deleted", e)
			}
			target, e := os.ReadFile(foreign)
			if e != nil || string(target) != string(sentinel) {
				t.Fatal("foreign data changed", e)
			}
			after, e := readFileState(canonical)
			if e != nil || string(before) != string(after) {
				t.Fatal("unsafe temporary altered canonical receipt", e)
			}
		})
	}
}
