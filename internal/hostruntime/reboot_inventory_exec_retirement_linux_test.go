//go:build linux

package hostruntime

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestexec"
	"github.com/shapehost/shapebox/internal/guestprotocol"
)

// execRetentionFixture builds an inventory root whose owner holds the exact
// output of the guest exec retention writers:
//
//   - an old windowed execution, written with the writer's own functions
//     (writeExclusive, preserveExecTerminal) because PersistentManager.Exec
//     refuses an already-expired command, then retired by the real
//     RetireExec, which removes its records and commits state.json with its
//     receipt;
//   - a live windowed execution through the real PersistentManager.Exec:
//     version 2 intent, completed result with retirement version 1 and its
//     terminal record;
//   - a live unwindowed execution through PersistentManager.Exec: version 1
//     intent and a retirement version 0 result;
//   - a live windowed execution whose transport fails, through
//     PersistentManager.Exec: version 2 intent, unknown result with
//     retirement version 0 and no terminal record.
type execRetentionFixture struct {
	q        RecoveryInventoryRequest
	root     string
	owner    string
	windowed string
	legacy   string
	retired  string
	unknown  string
}

func newExecRetentionFixture(t *testing.T) execRetentionFixture {
	t.Helper()
	q, add := inventoryFixture(t)
	owner := strings.Repeat("a", 32)
	add(owner, owner, 65536)
	q.Owners = []RecoveryOwnerClaim{{owner, strings.Repeat("d", 32), strings.Repeat("e", 32)}}
	root := q.FleetProfile.Workspace
	workspace := filepath.Join(root, "fleet", owner)
	m := &PersistentManager{ctx: context.Background(), p: q.FleetProfile}
	m.p.Workspace = workspace
	lock, e := persistentLock(workspace)
	if e != nil {
		t.Fatal(e)
	}
	m.lock = lock
	m.session = &execBackendFake{}
	m.active = PersistentStatus{OperationID: owner, CommandSHA256: strings.Repeat("b", 64), State: "running"}
	key, e := executiongrant.GenerateKey()
	if e != nil {
		t.Fatal(e)
	}
	signer, e := executiongrant.NewSigner(key)
	if e != nil {
		t.Fatal(e)
	}
	generation := q.OldGeneration.hash()
	command := func(id string, at time.Time, windowed bool) guestexec.Command {
		c := guestexec.Command{Version: 1, ExecID: id, ProjectID: strings.Repeat("d", 32), MachineID: strings.Repeat("e", 32), AssignmentID: strings.Repeat("f", 32), StartOperationID: owner, StartCommandSHA256: m.active.CommandSHA256, NodeID: q.NodeID, NodeGenerationSHA256: generation, MachineGeneration: 1, AssignmentEpoch: 1, Argv: []string{"/bin/echo", "once"}, Env: []string{}, Cwd: "/", TimeoutMS: 30000, MaxOutputBytes: 4096, IssuedAt: at, ExpiresAt: at.Add(5 * time.Minute)}
		if windowed {
			c.RequestWindowUnix = at.Unix()
		}
		return c
	}

	// The retired execution and its real retirement.
	retired := strings.Repeat("3", 32)
	old := command(retired, time.Now().UTC().Add(-2*time.Hour), true)
	hash, e := old.SHA256()
	if e != nil {
		t.Fatal(e)
	}
	dir, e := execDirectory(workspace)
	if e != nil {
		t.Fatal(e)
	}
	in := guestExecIntent{Version: 2, ExecID: retired, CommandSHA256: hash, StartOperationID: owner, StartedAt: old.IssuedAt, RetainUntil: old.ExpiresAt.Add(guestexec.ResultLifetime), RequestWindowUnix: old.RequestWindowUnix}
	exit := 0
	result := guestexec.Result{Version: 1, ExecID: retired, CommandSHA256: hash, Status: "completed", RetirementVersion: 1, ExitCode: &exit, StartedAt: old.IssuedAt, CompletedAt: old.IssuedAt.Add(time.Second), Stdout: []byte("private")}
	if e = writeExclusive(dir, retired+".intent.json", in); e != nil {
		t.Fatal(e)
	}
	if e = writeExclusive(dir, retired+".result.json", result); e != nil {
		t.Fatal(e)
	}
	if e = preserveExecTerminal(dir, in); e != nil {
		t.Fatal(e)
	}
	var entry guestexec.RetirementEntry
	if e = execRead(filepath.Join(dir, retired+".terminal.json"), &entry); e != nil {
		t.Fatal(e)
	}
	retirement := guestexec.RetirementCommand{Version: 1, RetirementID: strings.Repeat("4", 32), OwnerOperationID: owner, NodeID: q.NodeID, NodeGenerationSHA256: generation, Sequence: 1, RejectThroughUnix: time.Now().UTC().Add(-31 * time.Minute).Unix(), Entries: []guestexec.RetirementEntry{entry}}
	retirementHash, e := retirement.SHA256()
	if e != nil {
		t.Fatal(e)
	}
	grant, e := signer.SignExecRetirement(retirementHash, q.NodeID, generation, owner, retirement.RetirementID, time.Now().UTC())
	if e != nil {
		t.Fatal(e)
	}
	if _, e = m.RetireExec(context.Background(), retirement, grant, signer.PublicKey()); e != nil {
		t.Fatal("retire", e)
	}

	// Two live executions through the real writer.
	windowed, legacy := strings.Repeat("5", 32), strings.Repeat("6", 32)
	for _, item := range []struct {
		id       string
		windowed bool
	}{{windowed, true}, {legacy, false}} {
		c := command(item.id, time.Now().UTC(), item.windowed)
		if _, e = m.Exec(context.Background(), c, execGrant(t, c, signer), signer.PublicKey()); e != nil {
			t.Fatal("exec", item.id, e)
		}
	}
	unknown := strings.Repeat("7", 32)
	m.session = &execBackendFake{run: func(context.Context) (guestprotocol.Response, error) {
		return guestprotocol.Response{}, errors.New("transport lost")
	}}
	c := command(unknown, time.Now().UTC(), true)
	if r, e := m.Exec(context.Background(), c, execGrant(t, c, signer), signer.PublicKey()); e != nil || r.Status != "unknown" || r.RetirementVersion != 0 {
		t.Fatal("unknown exec", r.Status, r.RetirementVersion, e)
	}
	// The writer's exclusive owner lock ends with the old boot's manager.
	if e = lock.Close(); e != nil {
		t.Fatal(e)
	}
	return execRetentionFixture{q: q, root: root, owner: owner, windowed: windowed, legacy: legacy, retired: retired, unknown: unknown}
}

func (f execRetentionFixture) path(relative string) string {
	return filepath.Join(f.root, "fleet", f.owner, relative)
}

func (f execRetentionFixture) readJSON(t *testing.T, relative string, out any) {
	t.Helper()
	raw, e := os.ReadFile(f.path(relative))
	if e != nil {
		t.Fatal(e)
	}
	if e = json.Unmarshal(raw, out); e != nil {
		t.Fatal(e)
	}
}

func (f execRetentionFixture) rewrite(t *testing.T, relative string, value any) {
	t.Helper()
	if e := os.Remove(f.path(relative)); e != nil && !os.IsNotExist(e) {
		t.Fatal(e)
	}
	inventoryJSON(t, f.root, "fleet/"+f.owner+"/"+relative, value)
}

// rewriteState replaces state.json with a mutated state whose receipt is
// recomputed for the mutated command, so the state stays valid and only the
// binding under test differs.
func (f execRetentionFixture) rewriteState(t *testing.T, mutate func(*execRetirementState)) {
	t.Helper()
	var state execRetirementState
	f.readJSON(t, "exec-retirement/state.json", &state)
	mutate(&state)
	if state.Receipt != nil {
		hash, e := state.Command.SHA256()
		if e != nil {
			t.Fatal(e)
		}
		receipt := *state.Receipt
		receipt.CommandSHA256 = hash
		receipt.OwnerOperationID = state.Command.OwnerOperationID
		state.Receipt = &receipt
	}
	if !state.valid() {
		t.Fatal("fixture mutation made the state invalid")
	}
	f.rewrite(t, "exec-retirement/state.json", state)
}

func TestRebootInventoryAcceptsGuestExecRetentionWriterOutput(t *testing.T) {
	f := newExecRetentionFixture(t)
	names := map[string]bool{}
	entries, e := os.ReadDir(f.path("guest-exec"))
	if e != nil {
		t.Fatal(e)
	}
	for _, entry := range entries {
		names[entry.Name()] = true
	}
	for _, want := range []string{f.windowed + ".intent.json", f.windowed + ".result.json", f.windowed + ".terminal.json", f.legacy + ".intent.json", f.legacy + ".result.json", f.unknown + ".intent.json", f.unknown + ".result.json"} {
		if !names[want] {
			t.Fatalf("writer did not produce %s: %v", want, names)
		}
	}
	if len(names) != 7 {
		t.Fatalf("unexpected writer output %v", names)
	}
	var in guestExecIntent
	f.readJSON(t, "guest-exec/"+f.windowed+".intent.json", &in)
	var r guestexec.Result
	f.readJSON(t, "guest-exec/"+f.windowed+".result.json", &r)
	if in.Version != 2 || r.RetirementVersion != 1 {
		t.Fatalf("writer output is not the windowed form: intent %d result %d", in.Version, r.RetirementVersion)
	}
	graph, e := InspectRecoveryInventory(context.Background(), f.q)
	if e != nil {
		t.Fatal(e)
	}
	found := map[string]string{}
	for _, n := range graph.Nodes {
		found[n.Path] = n.Kind
	}
	base := "fleet/" + f.owner + "/"
	if found[base+"exec-retirement/state.json"] != "result" || found[base+"guest-exec/"+f.windowed+".terminal.json"] != "result" {
		t.Fatalf("retention records not in graph: %v", found)
	}
	raw, _ := json.Marshal(graph)
	if strings.Contains(string(raw), "once") || strings.Contains(string(raw), "private") {
		t.Fatal("private output copied into the graph")
	}
	again, e := InspectRecoveryInventory(context.Background(), f.q)
	if e != nil || again.SHA256() != graph.SHA256() {
		t.Fatal("read-only replay differs", e)
	}
}

func TestRebootInventoryRefusesTamperedGuestExecRetention(t *testing.T) {
	cases := []struct {
		name   string
		reason string
		path   string
		apply  func(*testing.T, execRetentionFixture)
	}{
		{"pending_successor", RecoveryRefusalUnfinishedExecRetirement, "exec-retirement/state.pending.json", func(t *testing.T, f execRetentionFixture) {
			var s execRetirementState
			f.readJSON(t, "exec-retirement/state.json", &s)
			f.rewrite(t, "exec-retirement/state.pending.json", s)
		}},
		{"committed_without_receipt", RecoveryRefusalUnfinishedExecRetirement, "exec-retirement/state.json", func(t *testing.T, f execRetentionFixture) {
			f.rewriteState(t, func(s *execRetirementState) { s.Receipt = nil })
		}},
		{"empty_fence_directory", RecoveryRefusalUnfinishedExecRetirement, "exec-retirement", func(t *testing.T, f execRetentionFixture) {
			if e := os.Remove(f.path("exec-retirement/state.json")); e != nil {
				t.Fatal(e)
			}
		}},
		{"foreign_node", RecoveryRefusalExecRetirementBinding, "exec-retirement/state.json", func(t *testing.T, f execRetentionFixture) {
			f.rewriteState(t, func(s *execRetirementState) { s.Command.NodeID = "other-node" })
		}},
		{"foreign_generation", RecoveryRefusalExecRetirementBinding, "exec-retirement/state.json", func(t *testing.T, f execRetentionFixture) {
			f.rewriteState(t, func(s *execRetirementState) { s.Command.NodeGenerationSHA256 = strings.Repeat("0", 64) })
		}},
		{"foreign_owner", RecoveryRefusalExecRetirementBinding, "exec-retirement/state.json", func(t *testing.T, f execRetentionFixture) {
			f.rewriteState(t, func(s *execRetirementState) { s.Command.OwnerOperationID = strings.Repeat("9", 32) })
		}},
		{"retired_record_remains", RecoveryRefusalExecRetirementBinding, "", func(t *testing.T, f execRetentionFixture) {
			var in guestExecIntent
			f.readJSON(t, "guest-exec/"+f.windowed+".intent.json", &in)
			in.ExecID = f.retired
			f.rewrite(t, "guest-exec/"+f.retired+".intent.json", in)
		}},
		{"receipt_for_other_command", RecoveryRefusalExecRetirementRecord, "exec-retirement/state.json", func(t *testing.T, f execRetentionFixture) {
			var s execRetirementState
			f.readJSON(t, "exec-retirement/state.json", &s)
			s.Receipt.CommandSHA256 = strings.Repeat("0", 64)
			f.rewrite(t, "exec-retirement/state.json", s)
		}},
		{"unknown_field", RecoveryRefusalExecRetirementRecord, "exec-retirement/state.json", func(t *testing.T, f execRetentionFixture) {
			raw, e := os.ReadFile(f.path("exec-retirement/state.json"))
			if e != nil {
				t.Fatal(e)
			}
			if e = os.WriteFile(f.path("exec-retirement/state.json"), append(raw[:len(raw)-1], []byte(`,"extra":1}`)...), 0600); e != nil {
				t.Fatal(e)
			}
		}},
		{"state_mode", RecoveryRefusalExecRetirementRecord, "exec-retirement/state.json", func(t *testing.T, f execRetentionFixture) {
			if e := os.Chmod(f.path("exec-retirement/state.json"), 0640); e != nil {
				t.Fatal(e)
			}
		}},
		{"unknown_name", RecoveryRefusalExecRetirementRecord, "exec-retirement/state.old.json", func(t *testing.T, f execRetentionFixture) {
			var s execRetirementState
			f.readJSON(t, "exec-retirement/state.json", &s)
			f.rewrite(t, "exec-retirement/state.old.json", s)
		}},
		{"fence_directory_mode", RecoveryRefusalExecRetirementRecord, "exec-retirement", func(t *testing.T, f execRetentionFixture) {
			if e := os.Chmod(f.path("exec-retirement"), 0750); e != nil {
				t.Fatal(e)
			}
		}},
		{"nested_directory", RecoveryRefusalExecRetirementRecord, "exec-retirement/nested", func(t *testing.T, f execRetentionFixture) {
			if e := os.Mkdir(f.path("exec-retirement/nested"), 0700); e != nil {
				t.Fatal(e)
			}
		}},
		// A second name outside the registered root (same filesystem): the
		// captured record is no longer the writer's single-link file.
		{"state_hard_link", "unsupported_object_or_byte_bound", "exec-retirement/state.json", func(t *testing.T, f execRetentionFixture) {
			if e := os.Link(f.path("exec-retirement/state.json"), filepath.Join(filepath.Dir(f.q.FleetProfile.Workspace), "state-link.json")); e != nil {
				t.Fatal(e)
			}
		}},
		{"state_symlink", "", "", func(t *testing.T, f execRetentionFixture) {
			if e := os.Symlink("state.json", f.path("exec-retirement/state.link.json")); e != nil {
				t.Fatal(e)
			}
		}},
		{"terminal_symlink", "", "", func(t *testing.T, f execRetentionFixture) {
			if e := os.Remove(f.path("guest-exec/" + f.windowed + ".terminal.json")); e != nil {
				t.Fatal(e)
			}
			if e := os.Symlink(f.windowed+".result.json", f.path("guest-exec/"+f.windowed+".terminal.json")); e != nil {
				t.Fatal(e)
			}
		}},
		// A terminal field other than the result hash: only the exact
		// entry preserveExecTerminal derives from the intent is accepted.
		{"terminal_request_window", "guest exec terminal binding", "", func(t *testing.T, f execRetentionFixture) {
			var entry guestexec.RetirementEntry
			f.readJSON(t, "guest-exec/"+f.windowed+".terminal.json", &entry)
			entry.RequestWindowUnix++
			f.rewrite(t, "guest-exec/"+f.windowed+".terminal.json", entry)
		}},
		// Only a completed windowed result is retirement-eligible.
		{"unknown_windowed_result_marked", "guest exec result binding", "", func(t *testing.T, f execRetentionFixture) {
			var r guestexec.Result
			f.readJSON(t, "guest-exec/"+f.unknown+".result.json", &r)
			r.RetirementVersion = 1
			f.rewrite(t, "guest-exec/"+f.unknown+".result.json", r)
		}},
		{"terminal_result_hash", "guest exec terminal binding", "", func(t *testing.T, f execRetentionFixture) {
			var entry guestexec.RetirementEntry
			f.readJSON(t, "guest-exec/"+f.windowed+".terminal.json", &entry)
			entry.ResultSHA256 = strings.Repeat("0", 64)
			f.rewrite(t, "guest-exec/"+f.windowed+".terminal.json", entry)
		}},
		{"terminal_for_unwindowed", "guest exec terminal binding", "", func(t *testing.T, f execRetentionFixture) {
			var entry guestexec.RetirementEntry
			f.readJSON(t, "guest-exec/"+f.windowed+".terminal.json", &entry)
			entry.ExecID = f.legacy
			f.rewrite(t, "guest-exec/"+f.legacy+".terminal.json", entry)
		}},
		{"terminal_without_result", "guest exec terminal without result", "", func(t *testing.T, f execRetentionFixture) {
			if e := os.Remove(f.path("guest-exec/" + f.windowed + ".result.json")); e != nil {
				t.Fatal(e)
			}
		}},
		{"windowed_result_unmarked", "guest exec result binding", "", func(t *testing.T, f execRetentionFixture) {
			var r guestexec.Result
			f.readJSON(t, "guest-exec/"+f.windowed+".result.json", &r)
			r.RetirementVersion = 0
			f.rewrite(t, "guest-exec/"+f.windowed+".result.json", r)
		}},
		{"unwindowed_result_marked", "guest exec result binding", "", func(t *testing.T, f execRetentionFixture) {
			var r guestexec.Result
			f.readJSON(t, "guest-exec/"+f.legacy+".result.json", &r)
			r.RetirementVersion = 1
			f.rewrite(t, "guest-exec/"+f.legacy+".result.json", r)
		}},
		{"intent_version_window", "guest exec intent binding", "", func(t *testing.T, f execRetentionFixture) {
			var in guestExecIntent
			f.readJSON(t, "guest-exec/"+f.windowed+".intent.json", &in)
			in.RequestWindowUnix = 1
			f.rewrite(t, "guest-exec/"+f.windowed+".intent.json", in)
		}},
		{"unknown_exec_phase", "guest exec record name or bound", "", func(t *testing.T, f execRetentionFixture) {
			var r guestexec.Result
			f.readJSON(t, "guest-exec/"+f.legacy+".result.json", &r)
			f.rewrite(t, "guest-exec/"+f.legacy+".retired.json", r)
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newExecRetentionFixture(t)
			if _, e := InspectRecoveryInventory(context.Background(), f.q); e != nil {
				t.Fatal("baseline refused", e)
			}
			c.apply(t, f)
			path := ""
			if c.path != "" {
				path = "fleet/" + f.owner + "/" + c.path
			}
			requireShutdownRefusal(t, f.q, c.reason, path)
		})
	}
}
