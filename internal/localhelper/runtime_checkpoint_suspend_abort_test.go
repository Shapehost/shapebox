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

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// helperSuspendAbortCommand aborts an R1 observation of a suspend whose node
// generation and artifacts are runtimeObservation's, so the abort route's
// current-generation check passes on a handler that observes it.
func helperSuspendAbortCommand() hostruntime.SuspendAbortCommand {
	s, _, _ := helperRecoveryCommands()
	observed := runtimeObservation()
	a := observed.Generation.Artifacts
	s.Source.NodeGenerationSHA256 = observed.SHA256
	s.Source.KernelSHA256, s.Source.RootFSSHA256, s.Source.DataDiskSHA256 = a.Kernel, a.RootFS, a.DataDisk
	s.Source.FirecrackerSHA256, s.Source.JailerSHA256, s.Source.InitrdSHA256 = a.Firecracker, a.Jailer, a.Initrd
	s.Resources = observed.Generation.EffectiveRuntimeProfile()
	s.Source.RuntimeProfileSHA256 = s.Resources.SHA256()
	now := time.Now().UTC()
	q := hostruntime.SuspendRecoveryProbe{Version: 1, ChallengeID: strings.Repeat("7", 32), Suspend: s, IssuedAt: now, ExpiresAt: now.Add(hostruntime.SuspendRecoveryProbeWindow)}
	o := helperSuspendObservation(q)
	o.ObservedAt = now
	return hostruntime.SuspendAbortCommand{Version: 1, OperationID: strings.Repeat("8", 32), Observation: o, IssuedAt: now}
}

// helperSuspendAbortResult is the receipt of an R1 abort whose Resume was sent
// one second after the command was issued.
func helperSuspendAbortResult(c hostruntime.SuspendAbortCommand, sent time.Time) hostruntime.SuspendAbortResult {
	return hostruntime.SuspendAbortResult{Version: 1, Command: c, CommandSHA256: c.SHA256(), Class: hostruntime.SuspendResiduePausedUnpublished, Runtime: *c.Observation.Runtime, Removed: append([]hostruntime.SuspendResidueObject{}, c.Observation.Residue...), ResumeSentAt: &sent, ClockSync: hostruntime.SuspendAbortClockSynced, CompletedAt: sent.Add(time.Second)}
}

type suspendAborterFake struct {
	runtimeFake
	calls, lookups int
	err            error
	replayed       bool
	// sent is the Resume send time of the receipt; zero means now.
	sent    time.Time
	mutate  func(*hostruntime.SuspendAbortResult)
	found   bool
	intent  bool
	lookErr error
}

func (f *suspendAborterFake) AbortSuspendReceipt(_ context.Context, c hostruntime.SuspendAbortCommand) (hostruntime.ExecutedReceipt[hostruntime.SuspendAbortResult], error) {
	f.calls++
	if f.err != nil {
		return hostruntime.ExecutedReceipt[hostruntime.SuspendAbortResult]{}, f.err
	}
	sent := f.sent
	if sent.IsZero() {
		sent = time.Now().UTC()
	}
	r := helperSuspendAbortResult(c, sent)
	if f.mutate != nil {
		f.mutate(&r)
	}
	out := hostruntime.ExecutedReceipt[hostruntime.SuspendAbortResult]{Result: r}
	if f.replayed {
		out.ExistingResultSHA256 = ckp100JSONSHA(r)
	}
	return out, nil
}

func (f *suspendAborterFake) LookupSuspendAbort(_ context.Context, c hostruntime.SuspendAbortCommand) (hostruntime.SuspendAbortResult, bool, bool, error) {
	f.lookups++
	if !f.found {
		return hostruntime.SuspendAbortResult{}, false, f.intent, f.lookErr
	}
	return helperSuspendAbortResult(c, c.IssuedAt.Add(time.Second)), true, f.intent, f.lookErr
}

// The abort command binds an abortable observation of its suspend, issued
// within the observation's life, and a new operation; its receipt binds the
// command, the observed residue and runtime, and the resume rule.
func TestSuspendAbortCommandAndReceiptBinding(t *testing.T) {
	c := helperSuspendAbortCommand()
	if !c.Valid() || c.SHA256() == "" || c.SHA256() == c.Suspend().SHA256() || c.SHA256() == c.Observation.Probe.SHA256() || c.ObservationSHA256() == "" {
		t.Fatal("fixture")
	}
	commands := map[string]func(*hostruntime.SuspendAbortCommand){
		"version":              func(c *hostruntime.SuspendAbortCommand) { c.Version = 2 },
		"suspend operation":    func(c *hostruntime.SuspendAbortCommand) { c.OperationID = c.Suspend().Source.SuspendOperationID },
		"start operation":      func(c *hostruntime.SuspendAbortCommand) { c.OperationID = c.Suspend().Source.StartOperationID },
		"checkpoint operation": func(c *hostruntime.SuspendAbortCommand) { c.OperationID = c.Suspend().CheckpointID },
		"held class": func(c *hostruntime.SuspendAbortCommand) {
			c.Observation.Class, c.Observation.Runtime, c.Observation.VMState = hostruntime.SuspendResidueOwnerLost, nil, ""
		},
		"before observation": func(c *hostruntime.SuspendAbortCommand) { c.IssuedAt = c.Observation.ObservedAt.Add(-time.Second) },
		"stale observation": func(c *hostruntime.SuspendAbortCommand) {
			c.IssuedAt = c.Observation.ObservedAt.Add(hostruntime.SuspendAbortObservationLife + time.Second)
		},
		"observation unbound": func(c *hostruntime.SuspendAbortCommand) { c.Observation.RequestSHA256 = strings.Repeat("0", 64) },
	}
	for name, f := range commands {
		x := helperSuspendAbortCommand()
		f(&x)
		if x.Valid() || x.SHA256() != "" {
			t.Error("command accepted:", name)
		}
	}
	sent := c.IssuedAt.Add(time.Second)
	if r := helperSuspendAbortResult(c, sent); !r.ValidFor(c) || !r.AuthorityAt().Equal(sent) {
		t.Fatal("receipt fixture")
	}
	other := helperSuspendAbortCommand()
	other.OperationID = strings.Repeat("9", 32)
	results := map[string]func(*hostruntime.SuspendAbortResult){
		"other command":      func(r *hostruntime.SuspendAbortResult) { r.Command, r.CommandSHA256 = other, other.SHA256() },
		"command digest":     func(r *hostruntime.SuspendAbortResult) { r.CommandSHA256 = strings.Repeat("0", 64) },
		"held class":         func(r *hostruntime.SuspendAbortResult) { r.Class = hostruntime.SuspendResidueOwnerLost },
		"other runtime":      func(r *hostruntime.SuspendAbortResult) { r.Runtime.PID++ },
		"partial removal":    func(r *hostruntime.SuspendAbortResult) { r.Removed = r.Removed[:1] },
		"foreign removal":    func(r *hostruntime.SuspendAbortResult) { r.Removed[0].Inode++ },
		"nil removal":        func(r *hostruntime.SuspendAbortResult) { r.Removed = nil },
		"paused not resumed": func(r *hostruntime.SuspendAbortResult) { r.ResumeSentAt = nil },
		"R0 resumed": func(r *hostruntime.SuspendAbortResult) {
			r.Class = hostruntime.SuspendResidueRunningUnpublished
		},
		"no clock sync": func(r *hostruntime.SuspendAbortResult) { r.ClockSync = hostruntime.SuspendAbortClockNotNeeded },
		"resume before command": func(r *hostruntime.SuspendAbortResult) {
			early := c.IssuedAt.Add(-time.Second)
			r.ResumeSentAt = &early
		},
		"resume after receipt": func(r *hostruntime.SuspendAbortResult) { r.CompletedAt = r.ResumeSentAt.Add(-time.Millisecond) },
	}
	for name, f := range results {
		r := helperSuspendAbortResult(c, sent)
		f(&r)
		if r.ValidFor(c) {
			t.Error("receipt accepted:", name)
		}
	}
	// A replay that found the guest already resumed (R1 observed, R0 now):
	// no Resume under this grant, the clock still synced.
	r := helperSuspendAbortResult(c, sent)
	r.Class, r.ResumeSentAt = hostruntime.SuspendResidueRunningUnpublished, nil
	if !r.ValidFor(c) || !r.AuthorityAt().Equal(r.CompletedAt) {
		t.Fatal("R1→R0 replay receipt refused")
	}
}

// The abort route verifies its own scope over the command digest, the node,
// the suspend's node generation and the abort operation, and the helper's
// current host generation, before the manager. A fresh receipt binds the
// grant at its Resume send (the steps after it may outlive the grant), a
// replayed one at entry. Typed refusals are 409s with their fixed text.
func TestSuspendAbortHelperDedicatedAuthority(t *testing.T) {
	scenarios := []string{"valid", "replayed", "completed_after_expiry", "sent_after_expiry", "suspend_scope", "probe_scope", "resume_abort_scope", "expired", "other_node", "suspend_operation", "other_generation", "rebooted", "changed_command", "unknown", "invalid_result", "unmanaged", "foreign_helper", "stale", "traced", "owner_lost", "undecided", "failed"}
	for _, scenario := range scenarios {
		t.Run(scenario, func(t *testing.T) {
			c := helperSuspendAbortCommand()
			s := c.Suspend().Source
			signer := sec15Signer(t)
			scope, hash, node, generation, operation := executiongrant.CheckpointSuspendAbortScope, c.SHA256(), s.NodeID, s.NodeGenerationSHA256, c.OperationID
			now := time.Now().UTC()
			until := now.Add(20 * time.Second)
			fake := &suspendAborterFake{}
			switch scenario {
			case "replayed":
				// Written under an earlier grant: binds at entry.
				fake.replayed, fake.sent = true, c.IssuedAt
			case "completed_after_expiry":
				fake.sent = until.Add(-500 * time.Millisecond)
				fake.mutate = func(r *hostruntime.SuspendAbortResult) { r.CompletedAt = until.Add(5 * time.Second) }
			case "sent_after_expiry":
				fake.sent = until.Add(time.Millisecond)
			case "suspend_scope":
				scope, hash, operation = executiongrant.CheckpointSuspendScope, c.Suspend().SHA256(), s.SuspendOperationID
			case "probe_scope":
				scope, hash, operation = executiongrant.CheckpointSuspendRecoveryProbeScope, c.Observation.Probe.SHA256(), s.SuspendOperationID
			case "resume_abort_scope":
				scope = executiongrant.CheckpointAbortScope
			case "expired":
				now, until = now.Add(-2*time.Minute), now.Add(-2*time.Minute+20*time.Second)
			case "other_node":
				node = "other"
			case "suspend_operation":
				operation = s.SuspendOperationID
			case "other_generation":
				generation = strings.Repeat("e", 64)
			case "invalid_result":
				fake.mutate = func(r *hostruntime.SuspendAbortResult) { r.Removed = r.Removed[:1] }
			case "stale":
				fake.err = hostruntime.ErrSuspendAbortObservationStale
			case "traced":
				fake.err = hostruntime.ErrSuspendAbortPublicationTraced
			case "owner_lost":
				fake.err = hostruntime.ErrSuspendAbortOwnerLost
			case "undecided":
				fake.err = hostruntime.ErrSuspendRecoveryUndecided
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
			raw, _ := json.Marshal(RuntimeSuspendAbortRequest{Command: c, Grant: grant})
			if scenario == "unknown" {
				raw = append(raw[:len(raw)-1], []byte(",\"extra\":true}")...)
			}
			helperNode := s.NodeID
			if scenario == "foreign_helper" {
				helperNode = "node-other"
			}
			observed := runtimeObservation()
			if scenario == "rebooted" {
				observed = rebootedObservation(t)
			}
			var manager persistentRuntime = fake
			if scenario == "unmanaged" {
				manager = &runtimeFake{}
			}
			h := runtimeHandler{manager: manager, trust: RuntimeTrust{NodeID: helperNode, PublicKey: signer.PublicKey()}, generation: func(context.Context) (hostruntime.GenerationObservation, error) { return observed, nil }}
			request := httptest.NewRequest("POST", checkpointPrefix+"suspend-abort", bytes.NewReader(raw))
			request.Header.Set("Content-Type", "application/json")
			response := httptest.NewRecorder()
			h.ServeHTTP(response, request)
			body := strings.TrimSpace(response.Body.String())
			switch scenario {
			case "valid", "replayed", "completed_after_expiry":
				var out hostruntime.SuspendAbortResult
				if response.Code != 200 || fake.calls != 1 || json.Unmarshal(response.Body.Bytes(), &out) != nil || !out.ValidFor(c) {
					t.Fatal(response.Code, body)
				}
			case "sent_after_expiry", "invalid_result", "failed":
				if response.Code != 409 || fake.calls != 1 || body != suspendAbortFailed {
					t.Fatal(response.Code, body)
				}
			case "stale", "traced", "owner_lost", "undecided":
				want := map[string]string{"stale": suspendAbortStale, "traced": suspendAbortTraced, "owner_lost": suspendAbortOwnerLost, "undecided": suspendAbortUndecided}[scenario]
				if response.Code != 409 || fake.calls != 1 || body != want {
					t.Fatal(response.Code, body)
				}
			case "unmanaged":
				if response.Code != 409 {
					t.Fatal(response.Code, body)
				}
			default:
				if response.Code == 200 || fake.calls != 0 {
					t.Fatalf("refused abort answered %d, manager calls %d", response.Code, fake.calls)
				}
			}
		})
	}
}

// The lookup answers from the journal: a receipt (with its intent), an intent
// without a result, or nothing. A receipt without its intent is refused.
func TestSuspendAbortHelperLookup(t *testing.T) {
	c := helperSuspendAbortCommand()
	for _, tc := range []struct {
		name          string
		found, intent bool
		code          int
	}{{"receipt", true, true, 200}, {"intent_without_result", false, true, 200}, {"absent", false, false, 200}, {"receipt_without_intent", true, false, 409}} {
		t.Run(tc.name, func(t *testing.T) {
			fake := &suspendAborterFake{found: tc.found, intent: tc.intent}
			h := runtimeHandler{manager: fake, trust: RuntimeTrust{NodeID: c.Suspend().Source.NodeID}}
			w := sec15Post(&h, checkpointPrefix+"suspend-abort-lookup", RuntimeSuspendAbortRequest{Command: c})
			if w.Code != tc.code || fake.lookups != 1 || fake.calls != 0 {
				t.Fatal(w.Code, w.Body.String())
			}
			if tc.code != 200 {
				return
			}
			var out RuntimeSuspendAbortLookupReply
			if decodeHelperResponse(w.Body.Bytes(), &out) != nil || out.Version != 1 || out.CommandSHA256 != c.SHA256() || out.Found != tc.found || out.Intent != tc.intent || (out.Result != nil) != tc.found {
				t.Fatalf("%+v", out)
			}
		})
	}
}

// The node's client turns the route's typed 409 text into the typed errors
// and nothing else.
func TestSuspendAbortClientTypedRefusals(t *testing.T) {
	for text, want := range map[string]error{suspendAbortStale: ErrSuspendAbortStale, suspendAbortTraced: ErrSuspendAbortTraced, suspendAbortOwnerLost: ErrSuspendAbortOwnerLost, suspendAbortUndecided: ErrSuspendAbortUndecided} {
		w := httptest.NewRecorder()
		w.WriteHeader(409)
		w.WriteString(text + "\n")
		rejection, ok := newHelperRejectionFor(w.Result(), checkpointPrefix+"suspend-abort").(*HelperRejection)
		if !ok || rejection.SuspendAbortRefusal() != want.Error() {
			t.Fatalf("%q: %+v", text, rejection)
		}
		// Another route's 409 never carries the text.
		w = httptest.NewRecorder()
		w.WriteHeader(409)
		w.WriteString(text + "\n")
		if other := newHelperRejectionFor(w.Result(), checkpointPrefix+"abort").(*HelperRejection); other.SuspendAbortRefusal() != "" {
			t.Fatal("text read on another route")
		}
	}
	if errors.Is(ErrSuspendAbortStale, ErrSuspendAbortTraced) {
		t.Fatal("typed errors alias")
	}
}
