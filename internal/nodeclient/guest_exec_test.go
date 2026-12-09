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
	"github.com/shapehost/shapebox/internal/guestexec"
	"github.com/shapehost/shapebox/internal/machines"
)

func nodeExecCommand() guestexec.Command {
	now := time.Now().UTC()
	start := testAssignedCommand()
	return guestexec.Command{Version: 1, ExecID: strings.Repeat("a", 32), ProjectID: strings.Repeat("b", 32), MachineID: start.MachineID, AssignmentID: start.AssignmentID, StartOperationID: start.OperationID, StartCommandSHA256: start.SHA256(), NodeID: start.NodeID, NodeGenerationSHA256: start.NodeGeneration, MachineGeneration: 1, AssignmentEpoch: 1, Argv: []string{"/bin/echo", "private-argument"}, Env: []string{"SECRET=private-env"}, Cwd: "/", TimeoutMS: 30000, MaxOutputBytes: guestexec.MaxOutputBytes, IssuedAt: now, ExpiresAt: now.Add(guestexec.CommandLifetime)}
}
func nodeExecResult(c guestexec.Command) guestexec.Result {
	hash, _ := c.SHA256()
	zero := 0
	return guestexec.Result{Version: 1, ExecID: c.ExecID, CommandSHA256: hash, Status: "completed", ExitCode: &zero, Stdout: []byte(strings.Repeat("x", guestexec.MaxOutputBytes)), StartedAt: c.IssuedAt, CompletedAt: c.IssuedAt.Add(time.Millisecond)}
}
func nodeExecGrant(t *testing.T, c guestexec.Command) executiongrant.Grant {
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
	grant, e := signer.SignExec(hash, c.NodeID, c.NodeGenerationSHA256, c.StartOperationID, c.ExecID, time.Now().UTC())
	if e != nil {
		t.Fatal(e)
	}
	return grant
}
func nodeExecReceipt(c guestexec.Command, r guestexec.Result) machines.ExecCompletion {
	hash, _ := c.SHA256()
	return machines.ExecCompletion{ExecID: c.ExecID, CommandSHA256: hash, ResultSHA256: execResultHash(r), ReceivedAt: time.Now().UTC()}
}
func TestExecSavedResultDrainsAfterLostAckWithoutFreshGrant(t *testing.T) {
	command := nodeExecCommand()
	grant := nodeExecGrant(t, command)
	result := nodeExecResult(command)
	receipt := nodeExecReceipt(command, result)
	var grants, acks, helpers atomic.Int32
	var dir string
	open, stateDir := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/nodes/exec/next":
			if acks.Load() > 0 {
				json.NewEncoder(w).Encode(map[string]any{"command": nil})
			} else {
				json.NewEncoder(w).Encode(map[string]any{"command": command})
			}
		case "/v1/nodes/exec/authorize":
			if grants.Add(1) > 1 {
				http.Error(w, "stopped", 409)
				return
			}
			json.NewEncoder(w).Encode(grant)
		case "/v1/nodes/exec/complete":
			var body struct {
				Command guestexec.Command `json:"command"`
				Result  guestexec.Result  `json:"result"`
			}
			if json.NewDecoder(r.Body).Decode(&body) != nil || body.Result.ValidateFor(body.Command) != nil {
				t.Error("bad completion body")
				http.Error(w, "bad", 400)
				return
			}
			raw, e := readExecFile(filepath.Join(dir, "guest-execs", command.ExecID+".json"))
			var state execState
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
	c.SetRuntimeExec(func(ctx context.Context, socket string, cmd guestexec.Command, g executiongrant.Grant) (guestexec.Result, error) {
		helpers.Add(1)
		raw, e := readExecFile(filepath.Join(dir, "guest-execs", cmd.ExecID+".json"))
		var s execState
		if e != nil || json.Unmarshal(raw, &s) != nil || !s.Intent {
			t.Error("helper preceded durable intent")
		}
		return result, nil
	})
	if e := c.ReconcileExec(context.Background()); e == nil {
		t.Fatal("lost acknowledgement not retained")
	}
	c.Close()
	c = open()
	defer c.Close()
	c.SetRuntimeExec(func(context.Context, string, guestexec.Command, executiongrant.Grant) (guestexec.Result, error) {
		t.Error("saved result reran helper")
		return guestexec.Result{}, errors.New("unexpected")
	})
	if e := c.ReconcileExec(context.Background()); e != nil {
		t.Fatal(e)
	}
	if grants.Load() != 1 || helpers.Load() != 1 || acks.Load() != 2 {
		t.Fatal(grants.Load(), helpers.Load(), acks.Load())
	}
	raw, e := readExecFile(filepath.Join(dir, "guest-execs", command.ExecID+".json"))
	var stored execState
	if e != nil || json.Unmarshal(raw, &stored) != nil || !stored.Retired || stored.Completion == nil || stored.Command != nil || stored.Result != nil {
		t.Fatal("receipt/tombstone not durable", e)
	}
	if strings.Contains(string(raw), "private-argument") || strings.Contains(string(raw), "private-env") {
		t.Fatal("acknowledged private command retained")
	}
}
func TestExecLostHelperReplyReplaysSameIdentityAndAuthorityLossIsUnknown(t *testing.T) {
	for _, denied := range []bool{false, true} {
		t.Run(map[bool]string{false: "recovery", true: "revoked"}[denied], func(t *testing.T) {
			command := nodeExecCommand()
			grant := nodeExecGrant(t, command)
			var grants, helpers, acks atomic.Int32
			terminalResults := make(chan guestexec.Result, 1)
			open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v1/nodes/exec/next":
					if acks.Load() > 0 {
						json.NewEncoder(w).Encode(map[string]any{"command": nil})
					} else {
						json.NewEncoder(w).Encode(map[string]any{"command": command})
					}
				case "/v1/nodes/exec/authorize":
					count := grants.Add(1)
					if denied && count > 1 {
						http.Error(w, "forbidden", 403)
						return
					}
					json.NewEncoder(w).Encode(grant)
				case "/v1/nodes/exec/complete":
					var body struct {
						Command guestexec.Command `json:"command"`
						Result  guestexec.Result  `json:"result"`
					}
					if json.NewDecoder(r.Body).Decode(&body) != nil {
						t.Error("bad request")
						return
					}
					terminalResults <- body.Result
					acks.Add(1)
					json.NewEncoder(w).Encode(nodeExecReceipt(body.Command, body.Result))
				default:
					http.NotFound(w, r)
				}
			}))
			c := open()
			defer func() { c.Close() }()
			callback := func(ctx context.Context, socket string, got guestexec.Command, g executiongrant.Grant) (guestexec.Result, error) {
				if got.ExecID != command.ExecID {
					t.Error("new execution identity")
				}
				if helpers.Add(1) == 1 {
					return guestexec.Result{}, errors.New("reply lost")
				}
				return nodeExecResult(got), nil
			}
			c.SetRuntimeExec(callback)
			if e := c.ReconcileExec(context.Background()); e == nil {
				t.Fatal("lost helper response accepted")
			}
			c.Close()
			c = open()
			c.SetRuntimeExec(callback)
			if e := c.ReconcileExec(context.Background()); e != nil {
				t.Fatal(e)
			}
			terminal := <-terminalResults
			if denied {
				if helpers.Load() != 1 || terminal.Status != "unknown" || len(terminal.Stdout) != 0 {
					t.Fatal("withdrawn authority retried helper", helpers.Load(), terminal.Status)
				}
			} else if helpers.Load() != 2 || terminal.Status != "completed" {
				t.Fatal(helpers.Load(), terminal.Status)
			}
		})
	}
}
func TestExecHelperDoesNotHoldLifecycleMutexAndWorkerCancels(t *testing.T) {
	command := nodeExecCommand()
	grant := nodeExecGrant(t, command)
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/nodes/exec/next":
			json.NewEncoder(w).Encode(map[string]any{"command": command})
		case "/v1/nodes/exec/authorize":
			json.NewEncoder(w).Encode(grant)
		default:
			http.NotFound(w, r)
		}
	}))
	c := open()
	defer c.Close()
	entered := make(chan struct{})
	c.SetRuntimeExec(func(ctx context.Context, _ string, _ guestexec.Command, _ executiongrant.Grant) (guestexec.Result, error) {
		close(entered)
		<-ctx.Done()
		return guestexec.Result{}, ctx.Err()
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); c.RunExecWorker(ctx, nil) }()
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
		t.Fatal("exec blocked lifecycle mutex")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("exec worker did not join cancellation")
	}
	records, e := c.readExecs()
	if e != nil || !records[command.ExecID].Intent || records[command.ExecID].Result != nil {
		t.Fatal("canceled attempt lost durable uncertainty", e)
	}
}
func TestExecExpiryPurgesPrivatePayloadWithoutDispatch(t *testing.T) {
	open, dir := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/nodes/exec/next" {
			t.Error("expired command dispatched or uploaded")
		}
		json.NewEncoder(w).Encode(map[string]any{"command": nil})
	}))
	c := open()
	defer c.Close()
	command := nodeExecCommand()
	command.IssuedAt = command.IssuedAt.Add(-21 * time.Minute)
	command.ExpiresAt = command.ExpiresAt.Add(-21 * time.Minute)
	hash, _ := command.SHA256()
	result := nodeExecResult(command)
	s := execState{Version: 1, ID: command.ExecID, Hash: hash, ExpiresAt: command.ExpiresAt, PrivateUntil: command.ExpiresAt.Add(guestexec.ResultLifetime), Intent: true, Command: &command, Result: &result, ResultHash: execResultHash(result)}
	if e := c.saveExec(s); e != nil {
		t.Fatal(e)
	}
	if e := c.ReconcileExec(context.Background()); e != nil {
		t.Fatal(e)
	}
	raw, e := readExecFile(filepath.Join(dir, "guest-execs", command.ExecID+".json"))
	var after execState
	if e != nil || json.Unmarshal(raw, &after) != nil || !after.Retired || after.Command != nil || after.Result != nil || after.Hash != hash {
		t.Fatal(after, e)
	}
	if strings.Contains(string(raw), "private-") {
		t.Fatal("expired private input retained")
	}
}
func TestExecMismatchedAckAndUnsafeInboxFailClosed(t *testing.T) {
	command := nodeExecCommand()
	grant := nodeExecGrant(t, command)
	result := nodeExecResult(command)
	var helpers atomic.Int32
	open, dir := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/nodes/exec/next":
			json.NewEncoder(w).Encode(map[string]any{"command": command})
		case "/v1/nodes/exec/authorize":
			json.NewEncoder(w).Encode(grant)
		case "/v1/nodes/exec/complete":
			receipt := nodeExecReceipt(command, result)
			receipt.ResultSHA256 = strings.Repeat("f", 64)
			json.NewEncoder(w).Encode(receipt)
		}
	}))
	c := open()
	defer c.Close()
	c.SetRuntimeExec(func(context.Context, string, guestexec.Command, executiongrant.Grant) (guestexec.Result, error) {
		helpers.Add(1)
		return result, nil
	})
	for i := 0; i < 2; i++ {
		if e := c.ReconcileExec(context.Background()); e == nil {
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
	if e := os.Symlink(foreign, filepath.Join(dir, "guest-execs", strings.Repeat("c", 32)+".json")); e != nil {
		t.Fatal(e)
	}
	if e := c.ReconcileExec(context.Background()); e == nil {
		t.Fatal("symlink inbox accepted")
	}
	raw, _ := os.ReadFile(foreign)
	if string(raw) != "protected" {
		t.Fatal("foreign file changed")
	}
}
func TestExecReconciliationRequiresHelperSocket(t *testing.T) {
	cfg := Config{ExecReconciliation: true}
	if cfg.Validate() == nil {
		t.Fatal("automatic exec without helper")
	}
}

func TestExecWithdrawnBeforeSendDoesNotStarveNextCommand(t *testing.T) {
	first := nodeExecCommand()
	second := first
	second.ExecID = strings.Repeat("c", 32)
	second.MachineID = strings.Repeat("d", 32)
	grant := nodeExecGrant(t, second)
	var completions, helpers atomic.Int32
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/nodes/exec/next":
			if completions.Load() == 0 {
				t.Error("new delivery before refused command acknowledged")
			}
			json.NewEncoder(w).Encode(map[string]any{"command": second})
		case "/v1/nodes/exec/authorize":
			var in struct {
				ExecID string `json:"exec_id"`
			}
			if json.NewDecoder(r.Body).Decode(&in) != nil {
				t.Error("bad authorize body")
			}
			if in.ExecID == first.ExecID {
				http.Error(w, "requester role revoked", 403)
				return
			}
			json.NewEncoder(w).Encode(grant)
		case "/v1/nodes/exec/complete":
			var in struct {
				Command guestexec.Command `json:"command"`
				Result  guestexec.Result  `json:"result"`
			}
			if json.NewDecoder(r.Body).Decode(&in) != nil {
				t.Error("bad completion body")
				return
			}
			if in.Command.ExecID == first.ExecID && (in.Result.Status != "rejected" || in.Result.ErrorCode != "unauthorized" || len(in.Result.Stdout) != 0) {
				t.Error("unsent command outcome overstated")
			}
			completions.Add(1)
			json.NewEncoder(w).Encode(nodeExecReceipt(in.Command, in.Result))
		default:
			http.NotFound(w, r)
		}
	}))
	c := open()
	defer c.Close()
	hash, _ := first.SHA256()
	// A crash or outage can leave a delivered command before grant acquisition.
	if e := c.saveExec(execState{Version: 1, ID: first.ExecID, Hash: hash, ExpiresAt: first.ExpiresAt, PrivateUntil: first.ExpiresAt.Add(guestexec.ResultLifetime), Command: &first}); e != nil {
		t.Fatal(e)
	}
	c.SetRuntimeExec(func(_ context.Context, _ string, command guestexec.Command, _ executiongrant.Grant) (guestexec.Result, error) {
		helpers.Add(1)
		if command.ExecID != second.ExecID {
			t.Error("withdrawn command sent to helper")
		}
		return nodeExecResult(command), nil
	})
	if e := c.ReconcileExec(context.Background()); e != nil {
		t.Fatal(e)
	}
	if completions.Load() != 2 || helpers.Load() != 1 {
		t.Fatal("withdrawn request starved eligible command", completions.Load(), helpers.Load())
	}
	records, e := c.readExecs()
	if e != nil || !records[first.ExecID].Retired || !records[second.ExecID].Retired {
		t.Fatal("terminal outcomes not retained", e)
	}
}

func TestExecCrashTemporaryPayloadIsDiscardedBeforeDispatch(t *testing.T) {
	for _, partial := range []bool{false, true} {
		t.Run(map[bool]string{false: "complete-temp", true: "partial-temp"}[partial], func(t *testing.T) {
			command := nodeExecCommand()
			result := nodeExecResult(command)
			hash, _ := command.SHA256()
			var uploads, helpers atomic.Int32
			var temporary string
			open, dir := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if _, e := os.Lstat(temporary); !os.IsNotExist(e) {
					t.Error("private crash temporary survived until network dispatch")
				}
				switch r.URL.Path {
				case "/v1/nodes/exec/complete":
					var in struct {
						Command guestexec.Command `json:"command"`
						Result  guestexec.Result  `json:"result"`
					}
					if e := json.NewDecoder(r.Body).Decode(&in); e != nil || in.Command.ExecID != command.ExecID || execResultHash(in.Result) != execResultHash(result) {
						t.Error("crash temporary replaced canonical result", e)
					}
					uploads.Add(1)
					json.NewEncoder(w).Encode(nodeExecReceipt(command, result))
				case "/v1/nodes/exec/next":
					json.NewEncoder(w).Encode(map[string]any{"command": nil})
				default:
					t.Error("crash temporary requested execution authority")
					http.NotFound(w, r)
				}
			}))
			c := open()
			defer func() { c.Close() }()
			c.SetRuntimeExec(func(context.Context, string, guestexec.Command, executiongrant.Grant) (guestexec.Result, error) {
				helpers.Add(1)
				return guestexec.Result{}, errors.New("temporary must never execute")
			})
			state := execState{Version: 1, ID: command.ExecID, Hash: hash, ExpiresAt: command.ExpiresAt, PrivateUntil: command.ExpiresAt.Add(guestexec.ResultLifetime), Intent: true, Command: &command, Result: &result, ResultHash: execResultHash(result)}
			if e := c.saveExec(state); e != nil {
				t.Fatal(e)
			}
			canonical := filepath.Join(dir, "guest-execs", command.ExecID+".json")
			before, e := readExecFile(canonical)
			if e != nil {
				t.Fatal(e)
			}
			// Simulate a process dying between writing/fsyncing a replacement and its
			// atomic rename. Its bytes are not committed state, even if valid JSON.
			tempState := state
			tempCommand := command
			tempCommand.Argv = []string{"/bin/echo", "private-uncommitted-crash-command"}
			tempState.Command = &tempCommand
			raw, e := json.Marshal(tempState)
			if e != nil {
				t.Fatal(e)
			}
			if partial {
				raw = raw[:len(raw)/2]
			}
			temporary = filepath.Join(dir, "guest-execs", ".pending-interrupted")
			if e = os.WriteFile(temporary, raw, 0600); e != nil {
				t.Fatal(e)
			}
			c.Close()
			c = open()
			c.SetRuntimeExec(func(context.Context, string, guestexec.Command, executiongrant.Grant) (guestexec.Result, error) {
				helpers.Add(1)
				return guestexec.Result{}, errors.New("temporary must never execute")
			})
			records, e := c.readExecs()
			if e != nil || len(records) != 1 || records[command.ExecID].ResultHash != state.ResultHash {
				t.Fatal("canonical state changed during recovery", e)
			}
			if _, e = os.Lstat(temporary); !os.IsNotExist(e) {
				t.Fatal("private crash temporary not removed", e)
			}
			after, e := readExecFile(canonical)
			if e != nil || string(before) != string(after) {
				t.Fatal("cleanup modified canonical stored result", e)
			}
			if e = c.ReconcileExec(context.Background()); e != nil {
				t.Fatal(e)
			}
			if uploads.Load() != 1 || helpers.Load() != 0 {
				t.Fatal("temporary replayed or canonical result lost", uploads.Load(), helpers.Load())
			}
		})
	}
}

func TestExecUnsafeCrashTemporaryIsPreservedAndBlocksDispatch(t *testing.T) {
	for _, kind := range []string{"symlink", "hardlink", "unsafe-mode"} {
		t.Run(kind, func(t *testing.T) {
			var calls, helpers atomic.Int32
			open, dir := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1); http.Error(w, "unexpected", 500) }))
			c := open()
			defer c.Close()
			c.SetRuntimeExec(func(context.Context, string, guestexec.Command, executiongrant.Grant) (guestexec.Result, error) {
				helpers.Add(1)
				return guestexec.Result{}, errors.New("unsafe temporary must block")
			})
			command := nodeExecCommand()
			result := nodeExecResult(command)
			hash, _ := command.SHA256()
			state := execState{Version: 1, ID: command.ExecID, Hash: hash, ExpiresAt: command.ExpiresAt, PrivateUntil: command.ExpiresAt.Add(guestexec.ResultLifetime), Intent: true, Command: &command, Result: &result, ResultHash: execResultHash(result)}
			if e := c.saveExec(state); e != nil {
				t.Fatal(e)
			}
			canonical := filepath.Join(dir, "guest-execs", command.ExecID+".json")
			before, e := readExecFile(canonical)
			if e != nil {
				t.Fatal(e)
			}
			foreign := filepath.Join(dir, "unrelated-private-target")
			sentinel := []byte("private crash bytes must not authorize foreign file deletion")
			if e = os.WriteFile(foreign, sentinel, 0600); e != nil {
				t.Fatal(e)
			}
			temporary := filepath.Join(dir, "guest-execs", ".pending-untrusted")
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
			if e = c.ReconcileExec(context.Background()); e == nil {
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
			after, e := readExecFile(canonical)
			if e != nil || string(before) != string(after) {
				t.Fatal("unsafe temporary altered canonical receipt", e)
			}
		})
	}
}
