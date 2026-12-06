package localhelper

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
)

// helperSuspendDisposalCommand is an R4 residue disposal command over a held
// owner_lost observation of the helper fixture's suspend: no runtime, two
// jail outputs and the capture memory left at rest.
func helperSuspendDisposalCommand() hostruntime.SuspendResidueDisposalCommand {
	a := helperSuspendAbortCommand()
	o := a.Observation
	o.Class, o.Runtime, o.VMState = hostruntime.SuspendResidueOwnerLost, nil, ""
	return hostruntime.SuspendResidueDisposalCommand{Version: 1, OperationID: strings.Repeat("9", 32), Observation: o, IssuedAt: o.ObservedAt.Add(time.Minute)}
}

func helperSuspendDisposalResult(c hostruntime.SuspendResidueDisposalCommand, at time.Time) hostruntime.SuspendResidueDisposalResult {
	return hostruntime.SuspendResidueDisposalResult{Version: 1, Command: c, CommandSHA256: c.SHA256(), Removed: append([]hostruntime.SuspendResidueObject{}, c.Observation.Residue...), CompletedAt: at}
}

type suspendDisposerFake struct {
	runtimeFake
	calls, lookups int
	err            error
	replayed       bool
	at             time.Time
	mutate         func(*hostruntime.SuspendResidueDisposalResult)
	found, intent  bool
}

func (f *suspendDisposerFake) DisposeSuspendResidueReceipt(_ context.Context, c hostruntime.SuspendResidueDisposalCommand) (hostruntime.ExecutedReceipt[hostruntime.SuspendResidueDisposalResult], error) {
	f.calls++
	if f.err != nil {
		return hostruntime.ExecutedReceipt[hostruntime.SuspendResidueDisposalResult]{}, f.err
	}
	at := f.at
	if at.IsZero() {
		at = time.Now().UTC()
	}
	r := helperSuspendDisposalResult(c, at)
	if f.mutate != nil {
		f.mutate(&r)
	}
	out := hostruntime.ExecutedReceipt[hostruntime.SuspendResidueDisposalResult]{Result: r}
	if f.replayed {
		out.ExistingResultSHA256 = ckp100JSONSHA(r)
	}
	return out, nil
}

func (f *suspendDisposerFake) LookupSuspendResidueDisposal(_ context.Context, c hostruntime.SuspendResidueDisposalCommand) (hostruntime.SuspendResidueDisposalResult, bool, bool, error) {
	f.lookups++
	if !f.found {
		return hostruntime.SuspendResidueDisposalResult{}, false, f.intent, nil
	}
	return helperSuspendDisposalResult(c, c.IssuedAt.Add(time.Second)), true, f.intent, nil
}

// The disposal command binds a held owner_lost observation of its suspend and
// a new operation; its receipt binds the command and exactly the observed
// residue.
func TestSuspendResidueDisposalCommandAndReceiptBinding(t *testing.T) {
	c := helperSuspendDisposalCommand()
	if !c.Valid() || c.SHA256() == "" || c.SHA256() == c.Suspend().SHA256() || len(c.Observation.Residue) == 0 {
		t.Fatal("fixture")
	}
	abort := helperSuspendAbortCommand()
	commands := map[string]func(*hostruntime.SuspendResidueDisposalCommand){
		"version":              func(c *hostruntime.SuspendResidueDisposalCommand) { c.Version = 2 },
		"suspend operation":    func(c *hostruntime.SuspendResidueDisposalCommand) { c.OperationID = c.Suspend().Source.SuspendOperationID },
		"start operation":      func(c *hostruntime.SuspendResidueDisposalCommand) { c.OperationID = c.Suspend().Source.StartOperationID },
		"checkpoint operation": func(c *hostruntime.SuspendResidueDisposalCommand) { c.OperationID = c.Suspend().CheckpointID },
		"challenge operation":  func(c *hostruntime.SuspendResidueDisposalCommand) { c.OperationID = c.Observation.Probe.ChallengeID },
		"abortable class":      func(c *hostruntime.SuspendResidueDisposalCommand) { c.Observation = abort.Observation },
		"publication traced": func(c *hostruntime.SuspendResidueDisposalCommand) {
			c.Observation.Class, c.Observation.Store.Stage = hostruntime.SuspendResiduePublicationTraced, true
		},
		"unclassifiable": func(c *hostruntime.SuspendResidueDisposalCommand) {
			c.Observation.Class, c.Observation.Residue = hostruntime.SuspendResidueUnclassifiable, []hostruntime.SuspendResidueObject{}
		},
		"before observation":  func(c *hostruntime.SuspendResidueDisposalCommand) { c.IssuedAt = c.Observation.ObservedAt.Add(-time.Second) },
		"observation unbound": func(c *hostruntime.SuspendResidueDisposalCommand) { c.Observation.RequestSHA256 = strings.Repeat("0", 64) },
	}
	for name, f := range commands {
		x := helperSuspendDisposalCommand()
		f(&x)
		if x.Valid() || x.SHA256() != "" {
			t.Error("command accepted:", name)
		}
	}
	// A held observation is final: a disposal admitted long after it is valid.
	late := helperSuspendDisposalCommand()
	late.IssuedAt = late.Observation.ObservedAt.Add(30 * 24 * time.Hour)
	if !late.Valid() {
		t.Fatal("late disposal refused")
	}
	at := c.IssuedAt.Add(time.Second)
	if r := helperSuspendDisposalResult(c, at); !r.ValidFor(c) || r.SHA256() == "" {
		t.Fatal("receipt fixture")
	}
	other := helperSuspendDisposalCommand()
	other.OperationID = strings.Repeat("6", 32)
	results := map[string]func(*hostruntime.SuspendResidueDisposalResult){
		"other command":    func(r *hostruntime.SuspendResidueDisposalResult) { r.Command, r.CommandSHA256 = other, other.SHA256() },
		"command digest":   func(r *hostruntime.SuspendResidueDisposalResult) { r.CommandSHA256 = strings.Repeat("0", 64) },
		"partial removal":  func(r *hostruntime.SuspendResidueDisposalResult) { r.Removed = r.Removed[:1] },
		"foreign removal":  func(r *hostruntime.SuspendResidueDisposalResult) { r.Removed[0].Inode++ },
		"nil removal":      func(r *hostruntime.SuspendResidueDisposalResult) { r.Removed = nil },
		"before command":   func(r *hostruntime.SuspendResidueDisposalResult) { r.CompletedAt = c.IssuedAt.Add(-time.Second) },
		"version":          func(r *hostruntime.SuspendResidueDisposalResult) { r.Version = 2 },
		"non-UTC complete": func(r *hostruntime.SuspendResidueDisposalResult) { r.CompletedAt = r.CompletedAt.In(time.FixedZone("x", 3600)) },
	}
	for name, f := range results {
		r := helperSuspendDisposalResult(c, at)
		f(&r)
		if r.ValidFor(c) {
			t.Error("receipt accepted:", name)
		}
	}
}

// The disposal route verifies its own scope over the command digest, the
// node, the suspend's node generation and the disposal operation before the
// manager, and never consults the current generation: R4 is the owner a
// helper restart or a reboot lost. A fresh receipt binds the grant at its
// completion, a replayed one at entry. Typed refusals are 409s with their
// fixed text.
func TestSuspendResidueDisposalHelperHistoricalAuthority(t *testing.T) {
	scenarios := []string{"valid", "replayed", "rebooted", "completed_after_expiry", "suspend_scope", "probe_scope", "abort_scope", "expired", "other_node", "suspend_operation", "other_generation", "changed_command", "unknown", "invalid_result", "unmanaged", "foreign_helper", "stale", "traced", "owner_live", "failed"}
	for _, scenario := range scenarios {
		t.Run(scenario, func(t *testing.T) {
			c := helperSuspendDisposalCommand()
			s := c.Suspend().Source
			signer := sec15Signer(t)
			scope, hash, node, generation, operation := executiongrant.CheckpointSuspendResidueDisposalScope, c.SHA256(), s.NodeID, s.NodeGenerationSHA256, c.OperationID
			now := time.Now().UTC()
			until := now.Add(20 * time.Second)
			fake := &suspendDisposerFake{}
			switch scenario {
			case "replayed":
				fake.replayed, fake.at = true, c.IssuedAt
			case "completed_after_expiry":
				fake.at = until.Add(5 * time.Second)
			case "suspend_scope":
				scope, hash, operation = executiongrant.CheckpointSuspendScope, c.Suspend().SHA256(), s.SuspendOperationID
			case "probe_scope":
				scope, hash, operation = executiongrant.CheckpointSuspendRecoveryProbeScope, c.Observation.Probe.SHA256(), s.SuspendOperationID
			case "abort_scope":
				scope = executiongrant.CheckpointSuspendAbortScope
			case "expired":
				now, until = now.Add(-2*time.Minute), now.Add(-2*time.Minute+20*time.Second)
			case "other_node":
				node = "other"
			case "suspend_operation":
				operation = s.SuspendOperationID
			case "other_generation":
				generation = strings.Repeat("e", 64)
			case "invalid_result":
				fake.mutate = func(r *hostruntime.SuspendResidueDisposalResult) { r.Removed = r.Removed[:1] }
			case "stale":
				fake.err = hostruntime.ErrSuspendDisposalStale
			case "traced":
				fake.err = hostruntime.ErrSuspendDisposalPublicationTraced
			case "owner_live":
				fake.err = hostruntime.ErrSuspendDisposalOwnerLive
			case "failed":
				fake.err = hostruntime.ErrRecoveryRequired
			}
			grant, err := signer.SignCheckpoint(scope, hash, node, generation, operation, now, until)
			if err != nil {
				t.Fatal(err)
			}
			if scenario == "changed_command" {
				c.OperationID = strings.Repeat("6", 32)
			}
			raw, _ := json.Marshal(RuntimeSuspendResidueDisposalRequest{Command: c, Grant: grant})
			if scenario == "unknown" {
				raw = append(raw[:len(raw)-1], []byte(",\"extra\":true}")...)
			}
			helperNode := s.NodeID
			if scenario == "foreign_helper" {
				helperNode = "node-other"
			}
			var manager persistentRuntime = fake
			if scenario == "unmanaged" {
				manager = &runtimeFake{}
			}
			// The route is historical: the current generation is never read,
			// so a reboot (a new generation) does not end its authority.
			h := runtimeHandler{manager: manager, trust: RuntimeTrust{NodeID: helperNode, PublicKey: signer.PublicKey()}, generation: func(context.Context) (hostruntime.GenerationObservation, error) {
				t.Error("disposal consulted the current generation")
				return rebootedObservation(t), nil
			}}
			request := httptest.NewRequest("POST", checkpointPrefix+"suspend-residue-dispose", bytes.NewReader(raw))
			request.Header.Set("Content-Type", "application/json")
			response := httptest.NewRecorder()
			h.ServeHTTP(response, request)
			body := strings.TrimSpace(response.Body.String())
			switch scenario {
			case "valid", "replayed", "rebooted":
				var out hostruntime.SuspendResidueDisposalResult
				if response.Code != 200 || fake.calls != 1 || json.Unmarshal(response.Body.Bytes(), &out) != nil || !out.ValidFor(c) {
					t.Fatal(response.Code, body)
				}
			case "completed_after_expiry", "invalid_result", "failed":
				if response.Code != 409 || fake.calls != 1 || body != suspendDisposalFailed {
					t.Fatal(response.Code, body)
				}
			case "stale", "traced", "owner_live":
				want := map[string]string{"stale": suspendDisposalStale, "traced": suspendDisposalTraced, "owner_live": suspendDisposalOwnerLive}[scenario]
				if response.Code != 409 || fake.calls != 1 || body != want {
					t.Fatal(response.Code, body)
				}
			case "unmanaged":
				if response.Code != 409 {
					t.Fatal(response.Code, body)
				}
			default:
				if response.Code == 200 || fake.calls != 0 {
					t.Fatalf("refused disposal answered %d, manager calls %d", response.Code, fake.calls)
				}
			}
		})
	}
}

// The lookup answers from the journal: a receipt (with its intent), an intent
// without a result, or nothing. A receipt without its intent is refused.
func TestSuspendResidueDisposalHelperLookup(t *testing.T) {
	c := helperSuspendDisposalCommand()
	for _, tc := range []struct {
		name          string
		found, intent bool
		code          int
	}{{"receipt", true, true, 200}, {"intent_without_result", false, true, 200}, {"absent", false, false, 200}, {"receipt_without_intent", true, false, 409}} {
		t.Run(tc.name, func(t *testing.T) {
			fake := &suspendDisposerFake{found: tc.found, intent: tc.intent}
			h := runtimeHandler{manager: fake, trust: RuntimeTrust{NodeID: c.Suspend().Source.NodeID}}
			w := sec15Post(&h, checkpointPrefix+"suspend-residue-dispose-lookup", RuntimeSuspendResidueDisposalRequest{Command: c})
			if w.Code != tc.code || fake.lookups != 1 || fake.calls != 0 {
				t.Fatal(w.Code, w.Body.String())
			}
			if tc.code != 200 {
				return
			}
			var out RuntimeSuspendResidueDisposalLookupReply
			if decodeHelperResponse(w.Body.Bytes(), &out) != nil || out.Version != 1 || out.CommandSHA256 != c.SHA256() || out.Found != tc.found || out.Intent != tc.intent || (out.Result != nil) != tc.found {
				t.Fatalf("%+v", out)
			}
		})
	}
}

// The node's client turns the route's typed 409 text into the typed errors.
func TestSuspendResidueDisposalClientTypedRefusals(t *testing.T) {
	for text, want := range map[string]error{suspendDisposalStale: ErrSuspendDisposalStale, suspendDisposalTraced: ErrSuspendDisposalTraced, suspendDisposalOwnerLive: ErrSuspendDisposalOwnerLive} {
		w := httptest.NewRecorder()
		w.WriteHeader(409)
		w.WriteString(text + "\n")
		rejection, ok := newHelperRejectionFor(w.Result(), checkpointPrefix+"suspend-residue-dispose").(*HelperRejection)
		if !ok || rejection.SuspendAbortRefusal() != want.Error() {
			t.Fatalf("%q: %+v", text, rejection)
		}
	}
	if errors.Is(ErrSuspendDisposalStale, ErrSuspendDisposalTraced) || suspendDisposalStale == suspendAbortStale {
		t.Fatal("typed errors alias")
	}
}

// CKP-105 follow-up S5b: the disposal, the abort, the suspend and the probe
// name the same suspend, node and node generation. No grant of another scope
// authorizes the disposal, whichever digest and operation it is signed over,
// and the disposal grant authorizes neither the abort nor the probe.
func TestSEC15SuspendResidueDisposalGrantDisjoint(t *testing.T) {
	s := sec15Signer(t)
	c := helperSuspendDisposalCommand()
	abort := helperSuspendAbortCommand()
	suspend, probe := c.Suspend(), c.Observation.Probe
	src := suspend.Source
	now := time.Now().UTC()
	sign := func(scope, hash, operation string) executiongrant.Grant {
		g, e := s.SignCheckpoint(scope, hash, src.NodeID, src.NodeGenerationSHA256, operation, now, now.Add(20*time.Second))
		if e != nil {
			t.Fatal(e)
		}
		return g
	}
	disposer := &suspendDisposerFake{}
	d := &runtimeHandler{manager: disposer, trust: RuntimeTrust{NodeID: src.NodeID, PublicKey: s.PublicKey()}}
	for _, scope := range []string{executiongrant.CheckpointSuspendScope, executiongrant.CheckpointSuspendRecoveryProbeScope, executiongrant.CheckpointSuspendAbortScope, executiongrant.CheckpointAbortScope, executiongrant.CheckpointCleanupScope} {
		for _, hash := range []string{suspend.SHA256(), probe.SHA256(), abort.SHA256(), c.SHA256()} {
			for _, op := range []string{src.SuspendOperationID, abort.OperationID, c.OperationID} {
				if w := sec15Post(d, checkpointPrefix+"suspend-residue-dispose", RuntimeSuspendResidueDisposalRequest{Command: c, Grant: sign(scope, hash, op)}); w.Code != 403 || disposer.calls != 0 {
					t.Fatalf("%s grant reached the disposal: %d calls=%d", scope, w.Code, disposer.calls)
				}
			}
		}
	}
	if w := sec15Post(d, checkpointPrefix+"suspend-residue-dispose", RuntimeSuspendResidueDisposalRequest{Command: c, Grant: sign(executiongrant.CheckpointSuspendResidueDisposalScope, c.SHA256(), src.SuspendOperationID)}); w.Code != 403 || disposer.calls != 0 {
		t.Fatalf("disposal grant over the suspend operation: %d", w.Code)
	}
	if w := sec15Post(d, checkpointPrefix+"suspend-residue-dispose", RuntimeSuspendResidueDisposalRequest{Command: c, Grant: sign(executiongrant.CheckpointSuspendResidueDisposalScope, c.SHA256(), c.OperationID)}); w.Code != 200 || disposer.calls != 1 {
		t.Fatalf("own disposal grant: %d %s calls=%d", w.Code, w.Body.String(), disposer.calls)
	}
	// The disposal grant never reaches the abort or the probe.
	observed := runtimeObservation()
	aborter := &suspendAborterFake{}
	a := &runtimeHandler{manager: aborter, trust: RuntimeTrust{NodeID: src.NodeID, PublicKey: s.PublicKey()}, generation: func(context.Context) (hostruntime.GenerationObservation, error) { return observed, nil }}
	observer := &suspendRecoveryObserverFake{}
	p := &runtimeHandler{manager: observer, trust: RuntimeTrust{NodeID: src.NodeID, PublicKey: s.PublicKey()}}
	for _, hash := range []string{abort.SHA256(), probe.SHA256(), c.SHA256()} {
		for _, op := range []string{src.SuspendOperationID, abort.OperationID, c.OperationID} {
			g := sign(executiongrant.CheckpointSuspendResidueDisposalScope, hash, op)
			if w := sec15Post(a, checkpointPrefix+"suspend-abort", RuntimeSuspendAbortRequest{Command: abort, Grant: g}); w.Code != 403 || aborter.calls != 0 {
				t.Fatalf("disposal grant reached the abort: %d", w.Code)
			}
			if w := sec15Post(p, checkpointPrefix+"suspend-recovery-probe", RuntimeSuspendRecoveryProbeRequest{Probe: probe, Grant: g}); w.Code != 403 || observer.calls != 0 {
				t.Fatalf("disposal grant reached the probe: %d", w.Code)
			}
		}
	}
}
