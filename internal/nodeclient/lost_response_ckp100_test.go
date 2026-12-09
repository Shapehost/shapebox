package nodeclient

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/transitiontest"
)

// ckp100NodeRun is the helper side of one sibling-family delivery: one
// durable receipt (or none), a lookup that returns it, and the execute
// response the mode loses, refuses or delays.
type ckp100NodeRun[R any] struct {
	mode       string
	durable    *R
	lookups    int
	executes   int
	lookupDown bool
	// grantFrom and grantUntil bound the execution grant the fixture CP
	// issued: the window inside which the helper may complete a receipt.
	grantFrom  time.Time
	grantUntil time.Time
}

func (n *ckp100NodeRun[R]) lookup() (R, bool, error) {
	var zero R
	n.lookups++
	if n.lookupDown {
		return zero, false, errors.New("helper restarting")
	}
	if n.durable != nil {
		return *n.durable, true, nil
	}
	return zero, false, nil
}

// execute runs one helper execution. build stamps this execution's receipt;
// foreign builds a receipt that is valid for the command but not for this
// execution.
func (n *ckp100NodeRun[R]) execute(build func(time.Time) R, foreign func() R) (R, error) {
	var zero R
	n.executes++
	switch n.mode {
	case "lost_before_receipt":
		return zero, errCKP100Lost
	case "foreign_receipt":
		r := foreign()
		n.durable = &r
		return zero, errCKP100Lost
	case "deadline_between_receipt_and_response":
		// Stamped and published inside the grant; the helper's response is
		// built only after the grant expired.
		r := build(n.grantUntil.Add(-time.Nanosecond))
		n.durable = &r
		time.Sleep(time.Until(n.grantUntil.Add(50 * time.Millisecond)))
		return zero, errors.New("409 unavailable")
	case "replay_after_deadline":
		r := build(time.Now().UTC())
		n.durable = &r
		n.lookupDown = true
		return zero, errCKP100Lost
	}
	// lost_after_receipt: the helper completed this execution inside its
	// grant and the response was lost. The receipt is stamped at the grant's
	// issue time, a fixed instant inside the window, not at time.Now(): the
	// node checks the window before it journals its intent and calls execute,
	// and under -race the journal write alone can outlast the 300 ms window
	// (TST-136). A real helper refuses an expired grant, so a receipt
	// completed after expiry is not this case. The window's end is covered by
	// deadline_between_receipt_and_response, and a receipt of another
	// execution by foreign_receipt.
	r := build(n.grantFrom)
	n.durable = &r
	return zero, errors.New("transport lost after receipt")
}

// errCKP100Lost is the lost execute response; an uncertain delivery returns it.
var errCKP100Lost = errors.New("transport lost")

// ckp100NodeFamily adapts one sibling family to the shared ordering test.
type ckp100NodeFamily[R any] struct {
	name   string
	state  func(*testing.T) checkpointState
	before func(*testing.T, *Client) // extra journals, if any
	prefix string
	// identity signs grants for this family.
	node, generation, operation string
	// prepare builds the CP prepare-authorize reply; nil for an execution
	// window family, whose authorize reply carries the execution.
	prepare      func(now time.Time) (request any, hash string, until time.Time)
	prepareScope string
	// executionHash decodes the execution a preparation family posts.
	executionHash func([]byte) string
	// window builds the execution of an execution window family.
	window func(now, until time.Time) (execution any, hash string)
	scope  string
	ack    func([]byte) any
	// startLookups counts the lookups of this family's receipt that a flush
	// runs before it executes anything.
	startLookups int
	runtime      func(*ckp100NodeRun[R]) CheckpointRuntime
	flush        func(*Client, checkpointState) error
	journal      func(checkpointState) *R
	sha          func(R) string
	// extra serves CP traffic of the family's flow outside the shared
	// authorize and complete paths, such as a lifecycle acknowledgement.
	extra func(path string) (reply any, ok bool)
	// uncertainGate: the family refuses to execute again while a prior
	// execution is uncertain, so a redelivery never adopts a foreign receipt
	// and never re-executes. The transition families re-prepare the same
	// command on redelivery by design, so their redelivery is not asserted.
	uncertainGate bool
}

func runCKP100Node[R any](t *testing.T, f ckp100NodeFamily[R]) {
	for _, mode := range []string{"lost_before_receipt", "lost_after_receipt", "deadline_between_receipt_and_response", "replay_after_deadline", "foreign_receipt"} {
		t.Run(f.name+"/"+mode, func(t *testing.T) {
			// A deep copy: a flush mutates the journal through its pointers.
			var s checkpointState
			raw, _ := json.Marshal(f.state(t))
			if json.Unmarshal(raw, &s) != nil || !s.valid() {
				t.Fatal("invalid fixture")
			}
			key, _ := executiongrant.GenerateKey()
			signer, _ := executiongrant.NewSigner(key)
			sign := func(scope, hash string, now, until time.Time) executiongrant.Grant {
				g, e := signer.SignCheckpoint(scope, hash, f.node, f.generation, f.operation, now, until)
				if e != nil {
					t.Error(e)
				}
				return g
			}
			n := &ckp100NodeRun[R]{mode: mode}
			prepares, authorizes, acks := 0, 0, 0
			open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				now := time.Now().UTC()
				body, _ := io.ReadAll(r.Body)
				switch r.URL.Path {
				case "/v1/nodes/checkpoints/" + f.prefix + "-prepare-authorize":
					prepares++
					request, hash, until := f.prepare(now)
					json.NewEncoder(w).Encode(map[string]any{"request": request, "grant": sign(f.prepareScope, hash, now, until)})
				case "/v1/nodes/checkpoints/" + f.prefix + "-authorize":
					authorizes++
					n.grantFrom, n.grantUntil = now, now.Add(300*time.Millisecond)
					if f.window != nil {
						x, hash := f.window(now, n.grantUntil)
						json.NewEncoder(w).Encode(map[string]any{"execution": x, "grant": sign(f.scope, hash, now, n.grantUntil)})
						return
					}
					json.NewEncoder(w).Encode(map[string]any{"grant": sign(f.scope, f.executionHash(body), now, n.grantUntil)})
				case "/v1/nodes/checkpoints/" + f.prefix + "-complete":
					acks++
					json.NewEncoder(w).Encode(f.ack(body))
				default:
					if f.extra != nil {
						if reply, ok := f.extra(r.URL.Path); ok {
							json.NewEncoder(w).Encode(reply)
							return
						}
					}
					t.Error("unrelated traffic", r.URL.Path)
					http.Error(w, "forbidden", 403)
				}
			}))
			client := open()
			client.cfg.HelperSocket = "/fixture"
			if f.before != nil {
				f.before(t, client)
			}
			client.SetCheckpointRuntime(f.runtime(n))
			saved := func() checkpointState {
				records, e := client.readCheckpoints()
				if e != nil {
					t.Fatal(e)
				}
				return records[s.key()]
			}
			if e := client.saveCheckpoint(s); e != nil {
				t.Fatal(e)
			}
			err := f.flush(client, s)
			// Exactly one lookup follows the refused or lost response, beyond
			// any lookup the flush ran before executing.
			if n.lookups != f.startLookups+1 {
				t.Fatal("lookups after lost response", n.lookups, f.startLookups)
			}
			if n.executes != 1 || authorizes != 1 {
				t.Fatal("execution repeated in one delivery", n.executes, authorizes)
			}
			switch mode {
			case "lost_after_receipt", "deadline_between_receipt_and_response":
				if err != nil || acks != 1 || n.durable == nil {
					t.Fatal("durable receipt not adopted after lost response", err, acks)
				}
				if r := f.journal(saved()); r == nil || f.sha(*r) != f.sha(*n.durable) {
					t.Fatal("adopted receipt not journaled")
				}
				if mode == "deadline_between_receipt_and_response" && !time.Now().After(n.grantUntil) {
					t.Fatal("fixture did not deliver after grant expiry")
				}
			default:
				if !errors.Is(err, errCKP100Lost) || acks != 0 {
					t.Fatal("uncertain execution reported", err, acks)
				}
				if p := saved(); !p.Intent || f.journal(p) != nil {
					t.Fatal("uncertain execution intent not preserved")
				}
			}
			if !f.uncertainGate && (mode == "lost_before_receipt" || mode == "foreign_receipt") {
				return
			}
			// Replay after the execution grant expired, from a restarted node.
			time.Sleep(time.Until(n.grantUntil.Add(50 * time.Millisecond)))
			n.lookupDown = false
			cfg := client.cfg
			client.Close()
			client, err = OpenHistoricalRecovery(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			client.SetCheckpointRuntime(f.runtime(n))
			before := acks
			err = f.flush(client, saved())
			switch mode {
			case "lost_after_receipt", "deadline_between_receipt_and_response":
				if err != nil || acks != before {
					t.Fatal("completed delivery redelivered", err, acks)
				}
			case "replay_after_deadline":
				if err != nil || acks != 1 {
					t.Fatal("replay did not deliver the recorded receipt", err, acks)
				}
				if r := f.journal(saved()); r == nil || f.sha(*r) != f.sha(*n.durable) {
					t.Fatal("replayed receipt not journaled")
				}
			default:
				if err == nil || acks != 0 {
					t.Fatal("uncertain execution completed without its receipt", err, acks)
				}
			}
			if n.executes != 1 || authorizes != 1 {
				t.Fatal("execution repeated", n.executes, authorizes)
			}
		})
	}
}

func ckp100Decode[T any](raw []byte) T {
	var v T
	json.Unmarshal(raw, &v)
	return v
}

// CKP-100: every sibling family of CKP-18 settles a refused, late or lost
// execute response by exactly one lookup in the same delivery, adopts only the
// receipt of the execution it sent, and never runs a second execution.
func TestSiblingFamiliesSettleLostResponseByOneLookup(t *testing.T) {
	inv := strings.Repeat("a", 64)
	other := strings.Repeat("9", 32)
	{
		s0 := disposalNodeFixture(t)
		q := s0.ResumeDisposal.Command
		type R = hostruntime.CheckpointResumeDisposalResult
		result := func(p hostruntime.CheckpointResumeDisposalPreparation, at time.Time) R {
			return R{Version: 1, Command: q, Preparation: p, QuarantineSHA256: q.Retirement.QuarantineSHA256, ObjectsRemoved: true, ReleasedCopyDiskMiB: q.CopyBudgetMiB(), CompletedAt: at}
		}
		runCKP100Node(t, ckp100NodeFamily[R]{
			name: "resume_disposal", state: func(*testing.T) checkpointState { return s0 }, prefix: "resume-disposal",
			node: q.Retirement.Command.Resume.Manifest.Source.NodeID, generation: q.Retirement.Command.Resume.Identity.NodeGenerationSHA256, operation: q.OperationID,
			prepare: func(now time.Time) (any, string, time.Time) {
				r := hostruntime.CheckpointResumeDisposalPreparationRequest{Version: 1, Command: q, IssuedAt: now, ExpiresAt: now.Add(25 * time.Second)}
				return r, r.SHA256(), r.ExpiresAt
			},
			prepareScope:  executiongrant.CheckpointResumeDisposalPrepareScope,
			executionHash: func(b []byte) string { return ckp100Decode[hostruntime.CheckpointResumeDisposalExecution](b).SHA256() },
			scope:         executiongrant.CheckpointResumeDisposalScope,
			ack: func(b []byte) any {
				got := ckp100Decode[R](b)
				return map[string]any{"disposal": machines.ResumeDisposalOperation{OperationID: q.OperationID, CheckpointID: s0.CheckpointID, Command: q, Result: &got}}
			},
			startLookups: 1,
			runtime: func(n *ckp100NodeRun[R]) CheckpointRuntime {
				return CheckpointRuntime{
					ResumeDisposalLookup: func(context.Context, string, hostruntime.CheckpointResumeDisposalCommand) (R, bool, error) {
						return n.lookup()
					},
					ResumeDisposalPrepare: func(_ context.Context, _ string, request hostruntime.CheckpointResumeDisposalPreparationRequest, _ executiongrant.Grant) (hostruntime.CheckpointResumeDisposalPreparation, error) {
						return hostruntime.CheckpointResumeDisposalPreparation{Version: 1, CommandSHA256: q.SHA256(), RequestSHA256: request.SHA256(), SessionID: strings.Repeat("b", 32), InventorySHA256: inv, PreparedAt: time.Now().UTC(), ExpiresAt: request.ExpiresAt}, nil
					},
					ResumeDisposalExecute: func(_ context.Context, _ string, e hostruntime.CheckpointResumeDisposalExecution, _ executiongrant.Grant) (R, error) {
						p := e.Preparation
						p.SessionID = other
						return n.execute(func(at time.Time) R { return result(e.Preparation, at) }, func() R { return result(p, time.Now().UTC()) })
					},
				}
			},
			flush:   func(c *Client, s checkpointState) error { return c.flushResumeDisposal(context.Background(), s) },
			journal: func(s checkpointState) *R { return s.ResumeDisposal.Result },
			sha:     func(r R) string { return r.SHA256() },
		})
	}
	{
		s0 := retirementNodeFixture(t)
		q := s0.ResumeRetirement.Command
		type R = hostruntime.CheckpointResumeRetirementResult
		result := func(p hostruntime.CheckpointResumeRetirementPreparation, at time.Time) R {
			return R{Version: 1, Command: q, FenceSHA256: q.FenceSHA256(), Preparation: p, QuarantineSHA256: p.InventorySHA256, RetainedDiskMiB: 64, CompletedAt: at}
		}
		runCKP100Node(t, ckp100NodeFamily[R]{
			name: "resume_retirement", state: func(*testing.T) checkpointState { return s0 }, prefix: "resume-retirement",
			node: q.Resume.Manifest.Source.NodeID, generation: q.Resume.Identity.NodeGenerationSHA256, operation: q.OperationID,
			prepare: func(now time.Time) (any, string, time.Time) {
				r := hostruntime.CheckpointResumeRetirementPreparationRequest{Version: 1, Command: q, IssuedAt: now, ExpiresAt: now.Add(25 * time.Second)}
				return r, r.SHA256(), r.ExpiresAt
			},
			prepareScope: executiongrant.CheckpointResumeRetirementPrepareScope,
			executionHash: func(b []byte) string {
				return ckp100Decode[hostruntime.CheckpointResumeRetirementExecution](b).SHA256()
			},
			scope: executiongrant.CheckpointResumeRetirementScope,
			ack: func(b []byte) any {
				got := ckp100Decode[R](b)
				return map[string]any{"checkpoint": machines.CheckpointOperation{ID: s0.CheckpointID, NodeID: q.Resume.Manifest.Source.NodeID, ResumeRetirementReceipt: &got}}
			},
			startLookups: 1,
			runtime: func(n *ckp100NodeRun[R]) CheckpointRuntime {
				return CheckpointRuntime{
					ResumeRetirementLookup: func(context.Context, string, hostruntime.CheckpointResumeRetirementCommand) (R, bool, error) {
						return n.lookup()
					},
					ResumeRetirementPrepare: func(_ context.Context, _ string, request hostruntime.CheckpointResumeRetirementPreparationRequest, _ executiongrant.Grant) (hostruntime.CheckpointResumeRetirementPreparation, error) {
						return hostruntime.CheckpointResumeRetirementPreparation{Version: 1, CommandSHA256: q.SHA256(), RequestSHA256: request.SHA256(), SessionID: strings.Repeat("b", 32), InventorySHA256: inv, PreparedAt: time.Now().UTC(), ExpiresAt: request.ExpiresAt}, nil
					},
					ResumeRetirementExecute: func(_ context.Context, _ string, e hostruntime.CheckpointResumeRetirementExecution, _ executiongrant.Grant) (R, error) {
						p := e.Preparation
						p.SessionID = other
						return n.execute(func(at time.Time) R { return result(e.Preparation, at) }, func() R { return result(p, time.Now().UTC()) })
					},
				}
			},
			flush:   func(c *Client, s checkpointState) error { return c.flushResumeRetirement(context.Background(), s) },
			journal: func(s checkpointState) *R { return s.ResumeRetirement.Result },
			sha:     func(r R) string { return r.SHA256() },
		})
	}
	{
		s0 := transitionAmbiguousNodeFixture(t)
		q := s0.TransitionAmbiguous.Command
		type R = hostruntime.TransitionAmbiguousResult
		result := func(p hostruntime.TransitionAmbiguousPreparation, at time.Time) R {
			r := transitiontest.AmbiguousDisposal().Retirement
			r.Command, r.Preparation = q, p
			r.Absence.ObservedAt, r.CompletedAt = at, at
			return r
		}
		runCKP100Node(t, ckp100NodeFamily[R]{
			name: "transition_ambiguous", state: func(*testing.T) checkpointState { return s0 }, prefix: "transition-ambiguous",
			node: q.Execution.Request.Command.Manifest.Source.NodeID, generation: q.Execution.Request.Command.Identity.NodeGenerationSHA256, operation: q.OperationID,
			prepare: func(now time.Time) (any, string, time.Time) {
				r := hostruntime.TransitionAmbiguousPreparationRequest{Version: 1, Command: q, IssuedAt: now, ExpiresAt: now.Add(25 * time.Second)}
				return r, r.SHA256(), r.ExpiresAt
			},
			prepareScope:  executiongrant.CheckpointTransitionAmbiguousPrepareScope,
			executionHash: func(b []byte) string { return ckp100Decode[hostruntime.TransitionAmbiguousExecution](b).SHA256() },
			scope:         executiongrant.CheckpointTransitionAmbiguousScope,
			ack: func(b []byte) any {
				got := ckp100Decode[R](b)
				return map[string]any{"checkpoint": machines.TransitionAmbiguousOperation{CheckpointID: s0.CheckpointID, Command: q, Result: &got}}
			},
			startLookups: 1,
			runtime: func(n *ckp100NodeRun[R]) CheckpointRuntime {
				return CheckpointRuntime{
					TransitionAmbiguousLookup: func(context.Context, string, hostruntime.TransitionAmbiguousCommand) (R, bool, error) {
						return n.lookup()
					},
					TransitionAmbiguousPrepare: func(_ context.Context, _ string, request hostruntime.TransitionAmbiguousPreparationRequest, _ executiongrant.Grant) (hostruntime.TransitionAmbiguousPreparation, error) {
						return hostruntime.TransitionAmbiguousPreparation{Version: 1, CommandSHA256: q.SHA256(), RequestSHA256: request.SHA256(), SessionID: strings.Repeat("b", 32), InventorySHA256: inv, PreparedAt: time.Now().UTC(), ExpiresAt: request.ExpiresAt}, nil
					},
					TransitionAmbiguousExecute: func(_ context.Context, _ string, e hostruntime.TransitionAmbiguousExecution, _ executiongrant.Grant) (R, error) {
						p := e.Preparation
						p.SessionID = other
						return n.execute(func(at time.Time) R { return result(e.Preparation, at) }, func() R { return result(p, time.Now().UTC()) })
					},
				}
			},
			flush:   func(c *Client, s checkpointState) error { return c.flushTransitionAmbiguous(context.Background(), s) },
			journal: func(s checkpointState) *R { return s.TransitionAmbiguous.Result },
			sha:     func(r R) string { return r.SHA256() },
		})
	}
	{
		s0 := transitionAmbiguousDisposalNodeFixture(t)
		q := s0.TransitionAmbiguousDisposal.Command
		type R = hostruntime.TransitionAmbiguousDisposalResult
		result := func(p hostruntime.TransitionAmbiguousDisposalPreparation, at time.Time) R {
			pin, _ := q.Retirement.Command.Prepared.SHA256()
			return R{Drain: hostruntime.TransitionAmbiguousDrain{Version: 1, CommandSHA256: q.SHA256(), PreparedSHA256: pin, RetirementSHA256: q.Retirement.SHA256(), DrainedAt: at}, Version: 1, Command: q, Preparation: p, QuarantineSHA256: q.Retirement.QuarantineSHA256, ObjectsRemoved: true, ReleasedCopyDiskMiB: q.CopyBudgetMiB(), CompletedAt: at}
		}
		runCKP100Node(t, ckp100NodeFamily[R]{
			name: "ambiguous_disposal", state: func(*testing.T) checkpointState { return s0 }, prefix: "transition-ambiguous-disposal",
			node: q.Retirement.Command.Execution.Request.Command.Manifest.Source.NodeID, generation: q.Retirement.Command.Execution.Request.Command.Identity.NodeGenerationSHA256, operation: q.OperationID,
			prepare: func(now time.Time) (any, string, time.Time) {
				r := hostruntime.TransitionAmbiguousDisposalPreparationRequest{Version: 1, Command: q, IssuedAt: now, ExpiresAt: now.Add(25 * time.Second)}
				return r, r.SHA256(), r.ExpiresAt
			},
			prepareScope: executiongrant.CheckpointTransitionAmbiguousDisposalPrepareScope,
			executionHash: func(b []byte) string {
				return ckp100Decode[hostruntime.TransitionAmbiguousDisposalExecution](b).SHA256()
			},
			scope: executiongrant.CheckpointTransitionAmbiguousDisposalScope,
			ack: func(b []byte) any {
				got := ckp100Decode[R](b)
				return map[string]any{"checkpoint": machines.TransitionAmbiguousDisposalOperation{CheckpointID: s0.CheckpointID, Command: q, Result: &got}}
			},
			startLookups: 1,
			runtime: func(n *ckp100NodeRun[R]) CheckpointRuntime {
				return CheckpointRuntime{
					TransitionAmbiguousDisposalLookup: func(context.Context, string, hostruntime.TransitionAmbiguousDisposalCommand) (R, bool, error) {
						return n.lookup()
					},
					TransitionAmbiguousDisposalPrepare: func(_ context.Context, _ string, request hostruntime.TransitionAmbiguousDisposalPreparationRequest, _ executiongrant.Grant) (hostruntime.TransitionAmbiguousDisposalPreparation, error) {
						return hostruntime.TransitionAmbiguousDisposalPreparation{Version: 1, CommandSHA256: q.SHA256(), RequestSHA256: request.SHA256(), SessionID: strings.Repeat("b", 32), InventorySHA256: inv, PreparedAt: time.Now().UTC(), ExpiresAt: request.ExpiresAt}, nil
					},
					TransitionAmbiguousDisposalExecute: func(_ context.Context, _ string, e hostruntime.TransitionAmbiguousDisposalExecution, _ executiongrant.Grant) (R, error) {
						p := e.Preparation
						p.SessionID = other
						return n.execute(func(at time.Time) R { return result(e.Preparation, at) }, func() R { return result(p, time.Now().UTC()) })
					},
				}
			},
			flush: func(c *Client, s checkpointState) error {
				return c.flushTransitionAmbiguousDisposal(context.Background(), s)
			},
			journal: func(s checkpointState) *R { return s.TransitionAmbiguousDisposal.Result },
			sha:     func(r R) string { return r.SHA256() },
		})
	}
	{
		s0 := transitionDisposalNodeFixture(t)
		q := s0.TransitionDisposal.Command
		type R = hostruntime.TransitionDisposalResult
		result := func(p hostruntime.TransitionDisposalPreparation, at time.Time) R {
			return R{Version: 1, Command: q, Preparation: p, QuarantineSHA256: q.Retirement.QuarantineSHA256, ObjectsRemoved: true, ReleasedCopyDiskMiB: q.CopyBudgetMiB(), CompletedAt: at}
		}
		runCKP100Node(t, ckp100NodeFamily[R]{
			name: "transition_disposal", state: func(*testing.T) checkpointState { return s0 }, prefix: "transition-disposal",
			node: q.Retirement.Command.Resume.Manifest.Source.NodeID, generation: q.Retirement.Command.Resume.Identity.NodeGenerationSHA256, operation: q.OperationID,
			prepare: func(now time.Time) (any, string, time.Time) {
				r := hostruntime.TransitionDisposalPreparationRequest{Version: 1, Command: q, IssuedAt: now, ExpiresAt: now.Add(25 * time.Second)}
				return r, r.SHA256(), r.ExpiresAt
			},
			prepareScope:  executiongrant.CheckpointTransitionDisposalPrepareScope,
			executionHash: func(b []byte) string { return ckp100Decode[hostruntime.TransitionDisposalExecution](b).SHA256() },
			scope:         executiongrant.CheckpointTransitionDisposalScope,
			ack: func(b []byte) any {
				got := ckp100Decode[R](b)
				return map[string]any{"checkpoint": machines.TransitionDisposalOperation{CheckpointID: s0.CheckpointID, Command: q, Result: &got}}
			},
			startLookups: 1,
			runtime: func(n *ckp100NodeRun[R]) CheckpointRuntime {
				return CheckpointRuntime{
					TransitionDisposalLookup: func(context.Context, string, hostruntime.TransitionDisposalCommand) (R, bool, error) {
						return n.lookup()
					},
					TransitionDisposalPrepare: func(_ context.Context, _ string, request hostruntime.TransitionDisposalPreparationRequest, _ executiongrant.Grant) (hostruntime.TransitionDisposalPreparation, error) {
						return hostruntime.TransitionDisposalPreparation{Version: 1, CommandSHA256: q.SHA256(), RequestSHA256: request.SHA256(), SessionID: strings.Repeat("b", 32), InventorySHA256: inv, PreparedAt: time.Now().UTC(), ExpiresAt: request.ExpiresAt}, nil
					},
					TransitionDisposalExecute: func(_ context.Context, _ string, e hostruntime.TransitionDisposalExecution, _ executiongrant.Grant) (R, error) {
						p := e.Preparation
						p.SessionID = other
						return n.execute(func(at time.Time) R { return result(e.Preparation, at) }, func() R { return result(p, time.Now().UTC()) })
					},
				}
			},
			flush:   func(c *Client, s checkpointState) error { return c.flushTransitionDisposal(context.Background(), s) },
			journal: func(s checkpointState) *R { return s.TransitionDisposal.Result },
			sha:     func(r R) string { return r.SHA256() },
		})
	}
	{
		s0 := transitionPredecessorDisposalNodeFixture(t)
		q := s0.TransitionPredecessorDisposal.Command
		type R = hostruntime.TransitionPredecessorDisposalResult
		result := func(p hostruntime.TransitionPredecessorDisposalPreparation, at time.Time) R {
			return R{Version: 1, Command: q, Preparation: p, QuarantineSHA256: q.Retirement.QuarantineSHA256, ObjectsRemoved: true, ReleasedCopyDiskMiB: q.CopyBudgetMiB(), CompletedAt: at}
		}
		runCKP100Node(t, ckp100NodeFamily[R]{
			name: "predecessor_disposal", state: func(*testing.T) checkpointState { return s0 }, prefix: "transition-predecessor-disposal",
			node: q.Transition.Manifest.Source.NodeID, generation: q.Transition.Identity.NodeGenerationSHA256, operation: q.OperationID,
			prepare: func(now time.Time) (any, string, time.Time) {
				r := hostruntime.TransitionPredecessorDisposalPreparationRequest{Version: 1, Command: q, IssuedAt: now, ExpiresAt: now.Add(25 * time.Second)}
				return r, r.SHA256(), r.ExpiresAt
			},
			prepareScope: executiongrant.CheckpointTransitionPredecessorDisposalPrepareScope,
			executionHash: func(b []byte) string {
				return ckp100Decode[hostruntime.TransitionPredecessorDisposalExecution](b).SHA256()
			},
			scope: executiongrant.CheckpointTransitionPredecessorDisposalScope,
			ack: func(b []byte) any {
				got := ckp100Decode[R](b)
				return map[string]any{"checkpoint": machines.TransitionPredecessorDisposalOperation{CheckpointID: s0.CheckpointID, Command: q, Result: &got}}
			},
			startLookups: 1,
			runtime: func(n *ckp100NodeRun[R]) CheckpointRuntime {
				return CheckpointRuntime{
					TransitionPredecessorDisposalLookup: func(context.Context, string, hostruntime.TransitionPredecessorDisposalCommand) (R, bool, error) {
						return n.lookup()
					},
					TransitionPredecessorDisposalPrepare: func(_ context.Context, _ string, request hostruntime.TransitionPredecessorDisposalPreparationRequest, _ executiongrant.Grant) (hostruntime.TransitionPredecessorDisposalPreparation, error) {
						return hostruntime.TransitionPredecessorDisposalPreparation{Version: 1, CommandSHA256: q.SHA256(), RequestSHA256: request.SHA256(), SessionID: strings.Repeat("b", 32), InventorySHA256: inv, PreparedAt: time.Now().UTC(), ExpiresAt: request.ExpiresAt}, nil
					},
					TransitionPredecessorDisposalExecute: func(_ context.Context, _ string, e hostruntime.TransitionPredecessorDisposalExecution, _ executiongrant.Grant) (R, error) {
						p := e.Preparation
						p.SessionID = other
						return n.execute(func(at time.Time) R { return result(e.Preparation, at) }, func() R { return result(p, time.Now().UTC()) })
					},
				}
			},
			flush: func(c *Client, s checkpointState) error {
				return c.flushTransitionPredecessorDisposal(context.Background(), s)
			},
			journal: func(s checkpointState) *R { return s.TransitionPredecessorDisposal.Result },
			sha:     func(r R) string { return r.SHA256() },
		})
	}
	{
		s0 := transitionTerminalNodeFixture(t)
		q := s0.TransitionTerminal.Command
		type R = hostruntime.TransitionTerminalResult
		result := func(p hostruntime.TransitionTerminalPreparation, at time.Time) R {
			return R{Version: 1, Command: q, Preparation: p, QuarantineSHA256: p.InventorySHA256, RetainedDiskMiB: 64, CompletedAt: at}
		}
		runCKP100Node(t, ckp100NodeFamily[R]{
			name: "transition_terminal", state: func(*testing.T) checkpointState { return s0 }, prefix: "transition-terminal",
			node: q.Resume.Manifest.Source.NodeID, generation: q.Resume.Identity.NodeGenerationSHA256, operation: q.OperationID,
			prepare: func(now time.Time) (any, string, time.Time) {
				r := hostruntime.TransitionTerminalPreparationRequest{Version: 1, Command: q, IssuedAt: now, ExpiresAt: now.Add(25 * time.Second)}
				return r, r.SHA256(), r.ExpiresAt
			},
			prepareScope:  executiongrant.CheckpointTransitionTerminalPrepareScope,
			executionHash: func(b []byte) string { return ckp100Decode[hostruntime.TransitionTerminalExecution](b).SHA256() },
			scope:         executiongrant.CheckpointTransitionTerminalScope,
			ack: func(b []byte) any {
				got := ckp100Decode[R](b)
				return map[string]any{"checkpoint": machines.TransitionTerminalOperation{CheckpointID: s0.CheckpointID, Command: q, Result: &got}}
			},
			startLookups: 1,
			runtime: func(n *ckp100NodeRun[R]) CheckpointRuntime {
				return CheckpointRuntime{
					TransitionTerminalLookup: func(context.Context, string, hostruntime.TransitionTerminalCommand) (R, bool, error) {
						return n.lookup()
					},
					TransitionTerminalPrepare: func(_ context.Context, _ string, request hostruntime.TransitionTerminalPreparationRequest, _ executiongrant.Grant) (hostruntime.TransitionTerminalPreparation, error) {
						return hostruntime.TransitionTerminalPreparation{Version: 1, CommandSHA256: q.SHA256(), RequestSHA256: request.SHA256(), SessionID: strings.Repeat("b", 32), InventorySHA256: inv, PreparedAt: time.Now().UTC(), ExpiresAt: request.ExpiresAt}, nil
					},
					TransitionTerminalExecute: func(_ context.Context, _ string, e hostruntime.TransitionTerminalExecution, _ executiongrant.Grant) (R, error) {
						p := e.Preparation
						p.SessionID = other
						return n.execute(func(at time.Time) R { return result(e.Preparation, at) }, func() R { return result(p, time.Now().UTC()) })
					},
				}
			},
			flush:   func(c *Client, s checkpointState) error { return c.flushTransitionTerminal(context.Background(), s) },
			journal: func(s checkpointState) *R { return s.TransitionTerminal.Result },
			sha:     func(r R) string { return r.SHA256() },
		})
	}
	{
		q := ordinaryDisposalNodeFixture(t)
		type R = hostruntime.OrdinaryResumeDisposalResult
		state := func(*testing.T) checkpointState {
			return checkpointState{Version: 1, Phase: "ordinary-resume-disposal", CheckpointID: q.Recovery.Command.Resume.Manifest.CheckpointID, SHA256: q.SHA256(), OrdinaryResumeDisposal: &ordinaryResumeDisposalState{Command: q}}
		}
		runCKP100Node(t, ckp100NodeFamily[R]{
			name: "ordinary_disposal", state: state, prefix: "ordinary-resume-disposal",
			node: q.Recovery.Command.Resume.Manifest.Source.NodeID, generation: q.Recovery.Command.Resume.Identity.NodeGenerationSHA256, operation: q.OperationID,
			prepare: func(now time.Time) (any, string, time.Time) {
				r := hostruntime.OrdinaryResumeDisposalPreparationRequest{Version: 1, Command: q, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
				return r, r.SHA256(), r.ExpiresAt
			},
			prepareScope:  executiongrant.OrdinaryResumeDisposalPrepareScope,
			executionHash: func(b []byte) string { return ckp100Decode[hostruntime.OrdinaryResumeDisposalExecution](b).SHA256() },
			scope:         executiongrant.OrdinaryResumeDisposalScope,
			ack: func(b []byte) any {
				return map[string]any{"disposal": ckp100Decode[R](b), "replayed": false}
			},
			startLookups: 1,
			runtime: func(n *ckp100NodeRun[R]) CheckpointRuntime {
				return CheckpointRuntime{
					OrdinaryResumeDisposalLookup: func(context.Context, string, hostruntime.OrdinaryResumeDisposalCommand) (R, bool, error) {
						return n.lookup()
					},
					OrdinaryResumeDisposalPrepare: func(_ context.Context, _ string, request hostruntime.OrdinaryResumeDisposalPreparationRequest, _ executiongrant.Grant) (hostruntime.OrdinaryResumeDisposalPreparation, error) {
						return ordinaryDisposalNodePreparation(request), nil
					},
					OrdinaryResumeDisposalExecute: func(_ context.Context, _ string, e hostruntime.OrdinaryResumeDisposalExecution, _ executiongrant.Grant) (R, error) {
						foreign := e
						foreign.Preparation.SessionID = other
						return n.execute(func(at time.Time) R { r := ordinaryDisposalNodeResult(e); r.CompletedAt = at; return r }, func() R { return ordinaryDisposalNodeResult(foreign) })
					},
				}
			},
			flush: func(c *Client, s checkpointState) error {
				return c.flushOrdinaryResumeDisposal(context.Background(), s)
			},
			journal:       func(s checkpointState) *R { return s.OrdinaryResumeDisposal.Result },
			sha:           func(r R) string { return r.SHA256() },
			uncertainGate: true,
		})
	}
	{
		q := ordinaryRecoveryNodeFixture(t)
		type R = hostruntime.OrdinaryResumeRecoveryResult
		state := func(*testing.T) checkpointState {
			return checkpointState{Version: 1, Phase: "ordinary-resume-recovery", CheckpointID: q.Resume.Manifest.CheckpointID, SHA256: q.SHA256(), OrdinaryResumeRecovery: &ordinaryResumeRecoveryState{Command: q}}
		}
		runCKP100Node(t, ckp100NodeFamily[R]{
			name: "ordinary_recovery", state: state, prefix: "ordinary-resume-recovery",
			node: q.Resume.Manifest.Source.NodeID, generation: q.Resume.Identity.NodeGenerationSHA256, operation: q.OperationID,
			prepare: func(now time.Time) (any, string, time.Time) {
				r := hostruntime.OrdinaryResumeRecoveryPreparationRequest{Version: 1, Command: q, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
				return r, r.SHA256(), r.ExpiresAt
			},
			prepareScope:  executiongrant.OrdinaryResumeRecoveryPrepareScope,
			executionHash: func(b []byte) string { return ckp100Decode[hostruntime.OrdinaryResumeRecoveryExecution](b).SHA256() },
			scope:         executiongrant.OrdinaryResumeRecoveryScope,
			ack: func(b []byte) any {
				return map[string]any{"recovery": ckp100Decode[R](b), "replayed": false}
			},
			startLookups: 1,
			runtime: func(n *ckp100NodeRun[R]) CheckpointRuntime {
				return CheckpointRuntime{
					OrdinaryResumeRecoveryLookup: func(context.Context, string, hostruntime.OrdinaryResumeRecoveryCommand) (R, bool, error) {
						return n.lookup()
					},
					OrdinaryResumeRecoveryPrepare: func(_ context.Context, _ string, request hostruntime.OrdinaryResumeRecoveryPreparationRequest, _ executiongrant.Grant) (hostruntime.OrdinaryResumeRecoveryPreparation, error) {
						return ordinaryRecoveryNodePreparation(request), nil
					},
					OrdinaryResumeRecoveryExecute: func(_ context.Context, _ string, e hostruntime.OrdinaryResumeRecoveryExecution, _ executiongrant.Grant) (R, error) {
						foreign := e
						foreign.Preparation.SessionID = other
						return n.execute(func(at time.Time) R { r := ordinaryRecoveryNodeResult(e); r.CompletedAt = at; return r }, func() R { return ordinaryRecoveryNodeResult(foreign) })
					},
				}
			},
			flush: func(c *Client, s checkpointState) error {
				return c.flushOrdinaryResumeRecovery(context.Background(), s)
			},
			journal:       func(s checkpointState) *R { return s.OrdinaryResumeRecovery.Result },
			sha:           func(r R) string { return r.SHA256() },
			uncertainGate: true,
		})
	}
	{
		base := ordinaryRecoveryNodeFixture(t)
		now := time.Now().UTC()
		originalRequest := hostruntime.OrdinaryResumeRecoveryPreparationRequest{Version: 1, Command: base, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
		originalPrep := ordinaryRecoveryNodePreparation(originalRequest)
		original := hostruntime.OrdinaryResumeRecoveryExecution{Command: base, Preparation: originalPrep}
		prior := checkpointState{Version: 1, Phase: "ordinary-resume-recovery", CheckpointID: base.Resume.Manifest.CheckpointID, SHA256: base.SHA256(), Intent: true, OrdinaryResumeRecovery: &ordinaryResumeRecoveryState{Command: base, Request: &originalRequest, Preparation: &originalPrep, ExecutionIntent: true}}
		q := hostruntime.OrdinaryResumeRecoveryRepairCommand{Version: 1, Sequence: 1, RepairID: strings.Repeat("8", 32), Command: base, PriorExecutionSHA256: original.SHA256(), IssuedAt: base.NotBefore, NotBefore: base.NotBefore.Add(hostruntime.OrdinaryResumeRecoveryGrantDrain)}
		type R = hostruntime.OrdinaryResumeRecoveryRepairResult
		state := func(*testing.T) checkpointState {
			return checkpointState{Version: 1, Phase: "ordinary-resume-recovery-repair", CheckpointID: base.Resume.Manifest.CheckpointID, SHA256: q.SHA256(), OrdinaryRecoveryRepair: &ordinaryRecoveryRepairState{Command: q}}
		}
		runCKP100Node(t, ckp100NodeFamily[R]{
			name: "recovery_repair", state: state, prefix: "ordinary-resume-recovery-repair",
			before: func(t *testing.T, c *Client) {
				if e := c.saveCheckpoint(prior); e != nil {
					t.Fatal(e)
				}
			},
			node: base.Resume.Manifest.Source.NodeID, generation: base.Resume.Identity.NodeGenerationSHA256, operation: q.RepairID,
			prepare: func(now time.Time) (any, string, time.Time) {
				r := hostruntime.OrdinaryResumeRecoveryRepairPreparationRequest{Version: 1, Repair: q, Request: hostruntime.OrdinaryResumeRecoveryPreparationRequest{Version: 1, Command: base, IssuedAt: now, ExpiresAt: now.Add(20 * time.Second)}}
				return r, r.SHA256(), r.Request.ExpiresAt
			},
			prepareScope: executiongrant.OrdinaryResumeRecoveryRepairPrepareScope,
			executionHash: func(b []byte) string {
				return ckp100Decode[hostruntime.OrdinaryResumeRecoveryRepairExecution](b).SHA256()
			},
			scope: executiongrant.OrdinaryResumeRecoveryRepairScope,
			ack: func(b []byte) any {
				return map[string]any{"repair": ckp100Decode[R](b), "replayed": false}
			},
			// The flush first looks up the original terminal receipt, which
			// stays absent until a repair commits; only repair receipt
			// lookups are counted.
			startLookups: 0,
			runtime: func(n *ckp100NodeRun[R]) CheckpointRuntime {
				return CheckpointRuntime{
					OrdinaryResumeRecoveryLookup: func(context.Context, string, hostruntime.OrdinaryResumeRecoveryCommand) (hostruntime.OrdinaryResumeRecoveryResult, bool, error) {
						if n.lookupDown {
							return hostruntime.OrdinaryResumeRecoveryResult{}, false, errors.New("helper restarting")
						}
						if n.durable != nil {
							return n.durable.Recovery, true, nil
						}
						return hostruntime.OrdinaryResumeRecoveryResult{}, false, nil
					},
					OrdinaryRecoveryRepairLookup: func(context.Context, string, hostruntime.OrdinaryResumeRecoveryRepairCommand) (R, bool, error) {
						return n.lookup()
					},
					OrdinaryRecoveryRepairPrepare: func(_ context.Context, _ string, request hostruntime.OrdinaryResumeRecoveryRepairPreparationRequest, _ executiongrant.Grant) (hostruntime.OrdinaryResumeRecoveryRepairPreparation, error) {
						return hostruntime.OrdinaryResumeRecoveryRepairPreparation{Version: 1, RepairSHA256: q.SHA256(), RequestSHA256: request.SHA256(), Preparation: ordinaryRecoveryNodePreparation(request.Request)}, nil
					},
					OrdinaryRecoveryRepairExecute: func(_ context.Context, _ string, e hostruntime.OrdinaryResumeRecoveryRepairExecution, _ executiongrant.Grant) (R, error) {
						foreign := e
						foreign.Preparation.Preparation.SessionID = other
						build := func(x hostruntime.OrdinaryResumeRecoveryRepairExecution, at time.Time) R {
							r := ordinaryRecoveryNodeResult(x.OrdinaryExecution())
							r.CompletedAt = at
							return R{Version: 1, Execution: x, Recovery: r}
						}
						return n.execute(func(at time.Time) R { return build(e, at) }, func() R { return build(foreign, time.Now().UTC()) })
					},
				}
			},
			flush: func(c *Client, s checkpointState) error {
				return c.flushOrdinaryRecoveryRepair(context.Background(), s)
			},
			journal:       func(s checkpointState) *R { return s.OrdinaryRecoveryRepair.Result },
			sha:           func(r R) string { return r.SHA256() },
			uncertainGate: true,
		})
	}
	{
		q, _ := transitiontest.Collect()
		type R = hostruntime.TransitionCollectResult
		state := func(*testing.T) checkpointState {
			c := q
			return checkpointState{Version: 1, Phase: "transition-collect", CheckpointID: q.Resume.Command.Manifest.CheckpointID, SHA256: q.SHA256(), TransitionCollect: &transitionCollectState{Command: &c}}
		}
		var issued time.Time
		runCKP100Node(t, ckp100NodeFamily[R]{
			name: "transition_collect", state: state, prefix: "transition-collect",
			node: q.Resume.Command.Manifest.Source.NodeID, generation: q.Resume.Command.Identity.NodeGenerationSHA256, operation: q.OperationID,
			window: func(now, until time.Time) (any, string) {
				issued = now
				x := hostruntime.TransitionCollectExecution{Version: 1, Command: q, DeliveryID: strings.Repeat("b", 32), IssuedAt: now, ExpiresAt: until}
				return x, x.SHA256()
			},
			scope: executiongrant.CheckpointTransitionCollectScope,
			ack: func(b []byte) any {
				got := ckp100Decode[R](b)
				return map[string]any{"checkpoint": machines.TransitionCollectOperation{CheckpointID: q.Resume.Command.Manifest.CheckpointID, Command: q, Result: &got}, "replayed": false}
			},
			startLookups: 1,
			runtime: func(n *ckp100NodeRun[R]) CheckpointRuntime {
				return CheckpointRuntime{
					TransitionCollectLookup: func(context.Context, string, hostruntime.TransitionCollectCommand) (R, bool, error) {
						return n.lookup()
					},
					TransitionCollectExecute: func(_ context.Context, _ string, x hostruntime.TransitionCollectExecution, _ executiongrant.Grant) (R, error) {
						// A receipt of the same command completed before this
						// execution's window is not this execution's receipt.
						return n.execute(func(at time.Time) R { return transitiontest.CollectResult(q, at) }, func() R { return transitiontest.CollectResult(q, issued.Add(-time.Minute)) })
					},
				}
			},
			flush:   func(c *Client, s checkpointState) error { return c.flushTransitionCollect(context.Background(), s) },
			journal: func(s checkpointState) *R { return s.TransitionCollect.Result },
			sha:     func(r R) string { return r.SHA256() },
		})
	}
	{
		q := transitiontest.Cleanup()
		type R = hostruntime.TransitionCleanupResult
		state := func(*testing.T) checkpointState {
			c := q
			return checkpointState{Version: 1, Phase: "transition-cleanup", CheckpointID: q.Checkpoints[0].CheckpointID, SHA256: q.SHA256(), TransitionCleanup: &transitionCleanupState{Command: &c}}
		}
		var issued time.Time
		runCKP100Node(t, ckp100NodeFamily[R]{
			name: "transition_cleanup", state: state, prefix: "transition-cleanup",
			node: q.NodeID, generation: q.NodeGenerationSHA256, operation: q.OperationID,
			window: func(now, until time.Time) (any, string) {
				issued = now
				x := hostruntime.TransitionCleanupExecution{Version: 1, Command: q, DeliveryID: strings.Repeat("b", 32), IssuedAt: now, ExpiresAt: until}
				return x, x.SHA256()
			},
			scope: executiongrant.CheckpointTransitionCleanupScope,
			ack: func(b []byte) any {
				return map[string]any{"operation_id": q.OperationID, "command_sha256": q.SHA256(), "result": ckp100Decode[R](b), "replayed": false}
			},
			startLookups: 1,
			runtime: func(n *ckp100NodeRun[R]) CheckpointRuntime {
				return CheckpointRuntime{
					TransitionCleanupLookup: func(context.Context, string, hostruntime.TransitionCleanupCommand) (R, bool, error) {
						return n.lookup()
					},
					TransitionCleanupExecute: func(_ context.Context, _ string, x hostruntime.TransitionCleanupExecution, _ executiongrant.Grant) (R, error) {
						return n.execute(func(at time.Time) R { return transitiontest.CleanupResult(q, at) }, func() R { return transitiontest.CleanupResult(q, issued.Add(-time.Minute)) })
					},
				}
			},
			flush:   func(c *Client, s checkpointState) error { return c.flushTransitionCleanup(context.Background(), s) },
			journal: func(s checkpointState) *R { return s.TransitionCleanup.Result },
			sha: func(r R) string {
				raw, _ := json.Marshal(r)
				return string(raw)
			},
		})
	}
}
