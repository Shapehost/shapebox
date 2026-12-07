package nodeclient

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/checkpoint"
	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"github.com/ccycv/agents-cloud/internal/machines"
)

// suspendAbortFixture is an abort command of nodeCheckpointFixture's suspend
// bound to a paused-unpublished (R1) observation, and its helper receipt.
func suspendAbortFixture() (hostruntime.SuspendAbortCommand, hostruntime.SuspendAbortResult) {
	command, _ := nodeCheckpointFixture()
	now := time.Now().UTC()
	q := hostruntime.SuspendRecoveryProbe{Version: 1, ChallengeID: strings.Repeat("7", 32), Suspend: command, IssuedAt: now, ExpiresAt: now.Add(hostruntime.SuspendRecoveryProbeWindow)}
	src := command.Source
	runtime := checkpoint.RuntimeIdentity{OperationID: src.StartOperationID, CommandSHA256: src.StartCommandSHA256, HostBootID: command.Compatibility.HostBootID, PID: 4242, StartTicks: 99, CgroupDevice: 1, CgroupInode: 2}
	o := hostruntime.SuspendRecoveryObservation{Version: 1, Probe: q, RequestSHA256: q.SHA256(), Class: hostruntime.SuspendResiduePausedUnpublished, Runtime: &runtime, VMState: "Paused", Residue: []hostruntime.SuspendResidueObject{{Name: "jail/checkpoint-" + command.CheckpointID + "-memory.bin", Device: 1, Inode: 7, Bytes: 1 << 20}}, ObservedAt: now}
	c := hostruntime.SuspendAbortCommand{Version: 1, OperationID: strings.Repeat("6", 32), Observation: o, IssuedAt: now}
	sent := now
	r := hostruntime.SuspendAbortResult{Version: 1, Command: c, CommandSHA256: c.SHA256(), Class: o.Class, Runtime: runtime, Removed: append([]hostruntime.SuspendResidueObject{}, o.Residue...), ResumeSentAt: &sent, ClockSync: hostruntime.SuspendAbortClockSynced, CompletedAt: now}
	if !c.Valid() || !r.ValidFor(c) {
		panic("invalid suspend abort fixture")
	}
	return c, r
}

type suspendAbortHarness struct {
	t                            *testing.T
	command                      hostruntime.SuspendAbortCommand
	receipt                      hostruntime.SuspendAbortResult
	signer                       *executiongrant.Signer
	deliver                      bool
	grants, completes, refusals  int
	aborts, lookups              int
	completeStatus, refuseStatus int
	authorizeStatus              int
	mutateGrant                  func(scope, hash, node, generation, operation *string)
	refused                      machines.SuspendAbortRefusalReport
	abort                        func() (hostruntime.SuspendAbortResult, error)
	lookup                       func() (hostruntime.SuspendAbortResult, bool, error)
	intentAtCall                 bool
	open                         func() *Client
	stateDirectory               string
}

func newSuspendAbortHarness(t *testing.T) *suspendAbortHarness {
	t.Helper()
	key, e := executiongrant.GenerateKey()
	if e != nil {
		t.Fatal(e)
	}
	signer, e := executiongrant.NewSigner(key)
	if e != nil {
		t.Fatal(e)
	}
	command, receipt := suspendAbortFixture()
	x := &suspendAbortHarness{t: t, command: command, receipt: receipt, signer: signer, deliver: true}
	src := command.Suspend().Source
	op := func(state string) machines.CheckpointOperation {
		s := command.Suspend()
		return machines.CheckpointOperation{ID: s.CheckpointID, NodeID: src.NodeID, State: state, SuspendCommand: &s, SuspendAbortCommand: &command}
	}
	x.open, _ = commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/nodes/checkpoints/next":
			if !x.deliver {
				json.NewEncoder(w).Encode(map[string]any{"checkpoint": nil})
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"checkpoint": op("suspend_aborting")})
		case "/v1/nodes/checkpoints/suspend-abort-authorize":
			x.grants++
			var in map[string]string
			if json.NewDecoder(r.Body).Decode(&in) != nil || in["checkpoint_id"] != command.Suspend().CheckpointID || in["command_sha256"] != command.SHA256() || len(in) != 2 {
				t.Error("authorize request", in)
			}
			if x.authorizeStatus != 0 {
				http.Error(w, `{"error":"conflict"}`, x.authorizeStatus)
				return
			}
			now := time.Now().UTC()
			scope, hash, node, generation, operation := executiongrant.CheckpointSuspendAbortScope, command.SHA256(), src.NodeID, src.NodeGenerationSHA256, command.OperationID
			if x.mutateGrant != nil {
				x.mutateGrant(&scope, &hash, &node, &generation, &operation)
			}
			g, e := signer.SignCheckpoint(scope, hash, node, generation, operation, now, now.Add(30*time.Second))
			if e != nil {
				t.Error(e)
			}
			json.NewEncoder(w).Encode(map[string]any{"grant": g})
		case "/v1/nodes/checkpoints/suspend-abort-complete":
			x.completes++
			var in hostruntime.SuspendAbortResult
			if json.NewDecoder(r.Body).Decode(&in) != nil || !in.ValidFor(command) {
				t.Error("invalid receipt posted")
			}
			if x.completeStatus != 0 {
				http.Error(w, `{"error":"x"}`, x.completeStatus)
				return
			}
			o := op("suspend_aborted")
			o.SuspendAbortReceipt = &in
			json.NewEncoder(w).Encode(map[string]any{"checkpoint": o, "replayed": false})
		case "/v1/nodes/checkpoints/suspend-abort-refuse":
			x.refusals++
			if json.NewDecoder(r.Body).Decode(&x.refused) != nil || !x.refused.Valid() {
				t.Error("invalid refusal posted")
			}
			if x.refuseStatus != 0 {
				http.Error(w, `{"error":"x"}`, x.refuseStatus)
				return
			}
			o := op("suspend_recovery_required")
			o.SuspendAbort = &machines.CheckpointSuspendAbortSummary{OperationID: command.OperationID, Outcome: "refused", Refusal: x.refused.Refusal}
			json.NewEncoder(w).Encode(map[string]any{"checkpoint": o, "replayed": false})
		default:
			t.Error("unexpected request", r.URL.Path)
			http.Error(w, "unexpected", 500)
		}
	}))
	return x
}

func (x *suspendAbortHarness) client() *Client {
	c := x.open()
	x.t.Cleanup(func() { c.Close() })
	c.cfg.HelperSocket = "/fixture"
	x.stateDirectory = c.cfg.StateDirectory
	c.SetCheckpointRuntime(CheckpointRuntime{
		SuspendAbort: func(_ context.Context, socket string, q hostruntime.SuspendAbortCommand, g executiongrant.Grant) (hostruntime.SuspendAbortResult, error) {
			x.aborts++
			src := q.Suspend().Source
			if socket != "/fixture" || q.SHA256() != x.command.SHA256() || executiongrant.VerifyCheckpointFor(x.signer.PublicKey(), g, executiongrant.CheckpointSuspendAbortScope, q.SHA256(), src.NodeID, src.NodeGenerationSHA256, q.OperationID, time.Now().UTC()) != nil {
				x.t.Error("helper got another command or grant")
			}
			x.intentAtCall = x.journaledIntent()
			if x.abort != nil {
				return x.abort()
			}
			return x.receipt, nil
		},
		SuspendAbortLookup: func(context.Context, string, hostruntime.SuspendAbortCommand) (hostruntime.SuspendAbortResult, bool, error) {
			x.lookups++
			if x.lookup != nil {
				return x.lookup()
			}
			return hostruntime.SuspendAbortResult{}, false, nil
		},
	})
	return c
}

// journaledIntent reports whether the abort's journal record carries the
// execution intent on disk.
func (x *suspendAbortHarness) journaledIntent() bool {
	raw, e := os.ReadFile(filepath.Join(x.stateDirectory, "checkpoints", "suspend-abort-"+x.command.SHA256()+".json"))
	if e != nil {
		return false
	}
	var s checkpointState
	return json.Unmarshal(raw, &s) == nil && s.Intent && s.SuspendAbort != nil
}

func (x *suspendAbortHarness) journal(t *testing.T) checkpointState {
	t.Helper()
	raw, e := os.ReadFile(filepath.Join(x.stateDirectory, "checkpoints", "suspend-abort-"+x.command.SHA256()+".json"))
	if e != nil {
		t.Fatal(e)
	}
	var s checkpointState
	if json.Unmarshal(raw, &s) != nil || !s.valid() {
		t.Fatal("invalid journal")
	}
	return s
}

// CKP-105 follow-up S4 at the node: a suspend_aborting delivery looks the
// abort up once, asks for a grant bound to the abort scope, the command
// digest, the node, the suspend's node generation and the abort operation,
// journals its intent before the helper call, posts the receipt, and records
// completion; the retained suspend's own record goes with it. The capability
// is advertised only with the runtime installed.
func TestSuspendAbortDelivery(t *testing.T) {
	x := newSuspendAbortHarness(t)
	c := x.client()
	// The retained suspend's own journal record (S1) and failure record.
	s := x.command.Suspend()
	retained := checkpointState{Version: 1, Phase: "suspend", CheckpointID: s.CheckpointID, SHA256: s.SHA256(), Suspend: &s, Intent: true}
	if e := c.saveCheckpoint(retained); e != nil {
		t.Fatal(e)
	}
	if e := c.ReconcileCheckpoints(context.Background()); e != nil {
		t.Fatal(e)
	}
	if x.lookups != 1 || x.grants != 1 || x.aborts != 1 || x.completes != 1 || x.refusals != 0 || !x.intentAtCall {
		t.Fatalf("lookups %d grants %d aborts %d completes %d refusals %d intent %v", x.lookups, x.grants, x.aborts, x.completes, x.refusals, x.intentAtCall)
	}
	records, e := c.readCheckpoints()
	if e != nil {
		t.Fatal(e)
	}
	for _, r := range records {
		if r.Phase == "suspend" {
			t.Fatal("the aborted suspend's record was kept")
		}
		if r.Phase == "suspend-abort" && !r.Completed {
			t.Fatal("abort not completed")
		}
	}
	x.deliver = false
	if e = c.ReconcileCheckpoints(context.Background()); e != nil || x.aborts != 1 || x.completes != 1 {
		t.Fatal("a completed abort ran again", x.aborts, x.completes, e)
	}
	c.mu.Lock()
	advertised := c.suspendAbortAdvertised()
	c.mu.Unlock()
	if !advertised {
		t.Fatal("capability not advertised")
	}
	c.SetCheckpointRuntime(CheckpointRuntime{})
	c.mu.Lock()
	advertised = c.suspendAbortAdvertised()
	c.mu.Unlock()
	if advertised {
		t.Fatal("capability advertised without the runtime")
	}
}

// After a lost helper response one lookup adopts the receipt of exactly this
// command; without one the abort stays uncertain, nothing is posted, and the
// next pass adopts the durable receipt without a second grant or call.
func TestSuspendAbortLostResponse(t *testing.T) {
	x := newSuspendAbortHarness(t)
	c := x.client()
	x.abort = func() (hostruntime.SuspendAbortResult, error) {
		return hostruntime.SuspendAbortResult{}, errors.New("helper response lost")
	}
	if e := c.ReconcileCheckpoints(context.Background()); e == nil {
		t.Fatal("uncertain abort hidden")
	}
	if x.aborts != 1 || x.completes != 0 || x.lookups != 2 {
		t.Fatal("uncertain", x.aborts, x.completes, x.lookups)
	}
	if s := x.journal(t); !s.Intent || s.SuspendAbort.Result != nil {
		t.Fatal("intent not kept")
	}
	x.lookup = func() (hostruntime.SuspendAbortResult, bool, error) { return x.receipt, true, nil }
	if e := c.ReconcileCheckpoints(context.Background()); e != nil {
		t.Fatal(e)
	}
	if x.aborts != 1 || x.grants != 1 || x.completes != 1 {
		t.Fatal("adoption", x.aborts, x.grants, x.completes)
	}
	// A receipt of another command is never adopted.
	y := newSuspendAbortHarness(t)
	cy := y.client()
	other := y.receipt
	other.ClockSync = hostruntime.SuspendAbortClockFailed
	y.lookup = func() (hostruntime.SuspendAbortResult, bool, error) {
		r := other
		r.CommandSHA256 = strings.Repeat("0", 64)
		return r, true, nil
	}
	if e := cy.ReconcileCheckpoints(context.Background()); e == nil || y.completes != 0 || y.aborts != 0 {
		t.Fatal("foreign lookup adopted", y.completes, e)
	}
}

// The helper's typed final refusal is journaled, then reported; a lost
// acknowledgement replays the report without a second helper call. A
// non-final error (undecided) is retried with a fresh grant and is never
// reported.
func TestSuspendAbortRefusalDelivery(t *testing.T) {
	x := newSuspendAbortHarness(t)
	c := x.client()
	x.abort = func() (hostruntime.SuspendAbortResult, error) {
		return hostruntime.SuspendAbortResult{}, &SuspendAbortRefused{Refusal: machines.SuspendAbortRefusedOwnerLost, Err: errors.New("suspend abort owner lost")}
	}
	x.refuseStatus = 503
	if e := c.ReconcileCheckpoints(context.Background()); e == nil {
		t.Fatal("lost refusal ACK hidden")
	}
	if s := x.journal(t); s.SuspendAbort.Refusal != machines.SuspendAbortRefusedOwnerLost || s.Completed {
		t.Fatal("refusal not journaled")
	}
	x.refuseStatus = 0
	if e := c.ReconcileCheckpoints(context.Background()); e != nil {
		t.Fatal(e)
	}
	if x.aborts != 1 || x.refusals != 2 || x.completes != 0 || x.refused.Refusal != machines.SuspendAbortRefusedOwnerLost || x.refused.OperationID != x.command.OperationID || x.refused.CommandSHA256 != x.command.SHA256() {
		t.Fatal("refusal", x.aborts, x.refusals, x.completes, x.refused)
	}
	if s := x.journal(t); !s.Completed {
		t.Fatal("refusal not completed")
	}

	y := newSuspendAbortHarness(t)
	cy := y.client()
	y.abort = func() (hostruntime.SuspendAbortResult, error) {
		return hostruntime.SuspendAbortResult{}, errors.New("suspend abort undecided")
	}
	cy.ReconcileCheckpoints(context.Background())
	cy.ReconcileCheckpoints(context.Background())
	if y.aborts != 2 || y.grants != 2 || y.refusals != 0 || y.completes != 0 {
		t.Fatal("undecided", y.aborts, y.grants, y.refusals, y.completes)
	}
}

// A grant that is not this abort's (scope, digest, node, generation,
// operation) or a CP refusal makes no helper call and journals no intent.
func TestSuspendAbortAuthorityBinding(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		grant  func(scope, hash, node, generation, operation *string)
	}{
		{name: "disabled", status: 409},
		{name: "suspend scope", grant: func(s, _, _, _, _ *string) { *s = executiongrant.CheckpointSuspendScope }},
		{name: "probe scope", grant: func(s, _, _, _, _ *string) { *s = executiongrant.CheckpointSuspendRecoveryProbeScope }},
		{name: "other digest", grant: func(_, h, _, _, _ *string) { *h = strings.Repeat("0", 64) }},
		{name: "other generation", grant: func(_, _, _, g, _ *string) { *g = strings.Repeat("0", 64) }},
		{name: "suspend operation", grant: func(_, _, _, _, o *string) { *o = strings.Repeat("d", 32) }},
		{name: "other node", grant: func(_, _, n, _, _ *string) { *n = "node-other" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := newSuspendAbortHarness(t)
			x.authorizeStatus, x.mutateGrant = tc.status, tc.grant
			c := x.client()
			if e := c.ReconcileCheckpoints(context.Background()); e == nil {
				t.Fatal("refused authority hidden")
			}
			if x.aborts != 0 || x.completes != 0 || x.refusals != 0 {
				t.Fatal("helper called", x.aborts)
			}
			if s := x.journal(t); s.Intent {
				t.Fatal("intent journaled without authority")
			}
		})
	}
}

// The journal record of the abort phase refuses any other phase payload, a
// receipt of another command and a refusal outside the fixed set.
func TestSuspendAbortJournalValidity(t *testing.T) {
	c, r := suspendAbortFixture()
	base := checkpointState{Version: 1, Phase: "suspend-abort", CheckpointID: c.Suspend().CheckpointID, SHA256: c.SHA256(), SuspendAbort: &suspendAbortState{Command: c}}
	if !base.valid() {
		t.Fatal("fixture")
	}
	s := c.Suspend()
	for name, mutate := range map[string]func(*checkpointState){
		"other payload":         func(x *checkpointState) { x.Suspend = &s },
		"result without intent": func(x *checkpointState) { x.SuspendAbort.Result = &r },
		"unknown refusal": func(x *checkpointState) {
			x.Intent = true
			x.SuspendAbort.Refusal = "undecided"
		},
		"result and refusal": func(x *checkpointState) {
			x.Intent = true
			x.SuspendAbort.Result = &r
			x.SuspendAbort.Refusal = machines.SuspendAbortRefusedOwnerLost
		},
		"completed without outcome": func(x *checkpointState) { x.Completed = true },
		"other checkpoint":          func(x *checkpointState) { x.CheckpointID = strings.Repeat("e", 32) },
		"payload on another phase":  func(x *checkpointState) { x.Phase = "suspend" },
	} {
		x := base
		state := *base.SuspendAbort
		x.SuspendAbort = &state
		mutate(&x)
		if x.valid() {
			t.Fatal(name, "accepted")
		}
	}
}

// The heartbeat advertises the S4 capability checkpoint_suspend_abort exactly
// when the abort runtime and a helper socket are installed, independently of
// the S5b residue disposal capability (both slices advertise side by side).
func TestHeartbeatAdvertisesSuspendAbortBesideDisposal(t *testing.T) {
	cp := newRevocationCP(t)
	var reports []map[string]json.RawMessage
	cp.set(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Sequence     int64                      `json:"sequence"`
			Capabilities map[string]json.RawMessage `json:"capabilities"`
		}
		json.NewDecoder(r.Body).Decode(&in)
		reports = append(reports, in.Capabilities)
		json.NewEncoder(w).Encode(map[string]any{"id": revokedTestNode, "state": "Validating", "sequence": in.Sequence})
	})
	c := cp.enrolled(t)
	c.cfg.HelperSocket = filepath.Join(t.TempDir(), "absent.sock")
	if e := c.Heartbeat(context.Background()); e != nil {
		t.Fatal(e)
	}
	c.SetCheckpointRuntime(CheckpointRuntime{
		SuspendAbort: func(context.Context, string, hostruntime.SuspendAbortCommand, executiongrant.Grant) (hostruntime.SuspendAbortResult, error) {
			return hostruntime.SuspendAbortResult{}, errors.New("unused")
		},
		SuspendAbortLookup: func(context.Context, string, hostruntime.SuspendAbortCommand) (hostruntime.SuspendAbortResult, bool, error) {
			return hostruntime.SuspendAbortResult{}, false, nil
		},
	})
	if e := c.Heartbeat(context.Background()); e != nil {
		t.Fatal(e)
	}
	c.SetSuspendResidueDisposer(func(context.Context, string, hostruntime.SuspendResidueDisposalCommand, executiongrant.Grant) (hostruntime.SuspendResidueDisposalResult, error) {
		return hostruntime.SuspendResidueDisposalResult{}, errors.New("unused")
	}, func(context.Context, string, hostruntime.SuspendResidueDisposalCommand) (*hostruntime.SuspendResidueDisposalResult, bool, error) {
		return nil, false, nil
	})
	if e := c.Heartbeat(context.Background()); e != nil {
		t.Fatal(e)
	}
	if len(reports) != 3 {
		t.Fatal("heartbeats", len(reports))
	}
	for i, want := range []struct{ abort, disposal bool }{{false, false}, {true, false}, {true, true}} {
		_, abort := reports[i][machines.SuspendAbortCapability]
		_, disposal := reports[i][machines.SuspendResidueDisposalCapability]
		if abort != want.abort || disposal != want.disposal || (abort && string(reports[i][machines.SuspendAbortCapability]) != "1") {
			t.Fatalf("heartbeat %d: abort %v disposal %v", i, abort, disposal)
		}
	}
}
