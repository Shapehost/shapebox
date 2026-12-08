package localhelper

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/transitiontest"
)

// lateReceipt makes a family fake publish its receipt at a chosen completion
// time and then hold the response until after the grant expired, as in the
// retained d03 cleanup (CKP-18): the response is built after expiry.
type lateReceipt struct {
	mu        sync.Mutex
	stamp     func() time.Time
	release   time.Time
	err       error
	during    func()
	existing  any // a replayed earlier receipt, returned unchanged
	calls     int
	committed string
}

func (l *lateReceipt) publish(completedAt *time.Time, sha func() string) error {
	l.mu.Lock()
	l.calls++
	if l.existing == nil {
		*completedAt = l.stamp()
	}
	if l.err == nil {
		l.committed = sha()
	}
	during := l.during
	l.mu.Unlock()
	if during != nil {
		during()
	}
	time.Sleep(time.Until(l.release))
	return l.err
}

type ckp100ResumeDisposalFake struct {
	*disposalHelperFake
	late *lateReceipt
}

func (f ckp100ResumeDisposalFake) DisposeCheckpointResume(ctx context.Context, q hostruntime.CheckpointResumeDisposalExecution) (hostruntime.CheckpointResumeDisposalResult, error) {
	r, _ := f.disposalHelperFake.DisposeCheckpointResume(ctx, q)
	if e, ok := f.late.existing.(hostruntime.CheckpointResumeDisposalResult); ok {
		r = e
	}
	return r, f.late.publish(&r.CompletedAt, func() string { return r.SHA256() })
}

type ckp100ResumeRetirementFake struct {
	*retirementHelperFake
	late *lateReceipt
}

func (f ckp100ResumeRetirementFake) RetireCheckpointResume(ctx context.Context, q hostruntime.CheckpointResumeRetirementExecution) (hostruntime.CheckpointResumeRetirementResult, error) {
	r, _ := f.retirementHelperFake.RetireCheckpointResume(ctx, q)
	if e, ok := f.late.existing.(hostruntime.CheckpointResumeRetirementResult); ok {
		r = e
	}
	return r, f.late.publish(&r.CompletedAt, func() string { return r.SHA256() })
}

type ckp100TransitionAmbiguousFake struct {
	*transitionAmbiguousHelperFake
	late *lateReceipt
}

func (f ckp100TransitionAmbiguousFake) ExecuteTransitionAmbiguous(ctx context.Context, q hostruntime.TransitionAmbiguousExecution) (hostruntime.TransitionAmbiguousResult, error) {
	r, _ := f.transitionAmbiguousHelperFake.ExecuteTransitionAmbiguous(ctx, q)
	if e, ok := f.late.existing.(hostruntime.TransitionAmbiguousResult); ok {
		r = e
	}
	err := f.late.publish(&r.CompletedAt, func() string { r.Absence.ObservedAt = r.CompletedAt; return r.SHA256() })
	r.Absence.ObservedAt = r.CompletedAt
	return r, err
}

type ckp100AmbiguousDisposalFake struct {
	*transitionAmbiguousDisposalHelperFake
	late *lateReceipt
}

func (f ckp100AmbiguousDisposalFake) DisposeTransitionAmbiguousCopy(ctx context.Context, q hostruntime.TransitionAmbiguousDisposalExecution) (hostruntime.TransitionAmbiguousDisposalResult, error) {
	r, _ := f.transitionAmbiguousDisposalHelperFake.DisposeTransitionAmbiguousCopy(ctx, q)
	if e, ok := f.late.existing.(hostruntime.TransitionAmbiguousDisposalResult); ok {
		r = e
	}
	return r, f.late.publish(&r.CompletedAt, func() string { return r.SHA256() })
}

type ckp100TransitionDisposalFake struct {
	*transitionDisposalHelperFake
	late *lateReceipt
}

func (f ckp100TransitionDisposalFake) DisposeTransitionCopy(ctx context.Context, q hostruntime.TransitionDisposalExecution) (hostruntime.TransitionDisposalResult, error) {
	r, _ := f.transitionDisposalHelperFake.DisposeTransitionCopy(ctx, q)
	if e, ok := f.late.existing.(hostruntime.TransitionDisposalResult); ok {
		r = e
	}
	return r, f.late.publish(&r.CompletedAt, func() string { return r.SHA256() })
}

type ckp100PredecessorDisposalFake struct {
	*transitionPredecessorDisposalHelperFake
	late *lateReceipt
}

func (f ckp100PredecessorDisposalFake) DisposeTransitionPredecessorCopy(ctx context.Context, q hostruntime.TransitionPredecessorDisposalExecution) (hostruntime.TransitionPredecessorDisposalResult, error) {
	r, _ := f.transitionPredecessorDisposalHelperFake.DisposeTransitionPredecessorCopy(ctx, q)
	if e, ok := f.late.existing.(hostruntime.TransitionPredecessorDisposalResult); ok {
		r = e
	}
	return r, f.late.publish(&r.CompletedAt, func() string { return r.SHA256() })
}

type ckp100TerminalFake struct {
	*transitionTerminalHelperFake
	late *lateReceipt
}

func (f ckp100TerminalFake) ExecuteTransitionTerminal(ctx context.Context, q hostruntime.TransitionTerminalExecution) (hostruntime.TransitionTerminalResult, error) {
	r, _ := f.transitionTerminalHelperFake.ExecuteTransitionTerminal(ctx, q)
	if e, ok := f.late.existing.(hostruntime.TransitionTerminalResult); ok {
		r = e
	}
	return r, f.late.publish(&r.CompletedAt, func() string { return r.SHA256() })
}

type ckp100OrdinaryDisposalFake struct {
	*ordinaryDisposalHelperFake
	late *lateReceipt
}

func (f ckp100OrdinaryDisposalFake) ExecuteOrdinaryResumeDisposal(ctx context.Context, q hostruntime.OrdinaryResumeDisposalExecution) (hostruntime.OrdinaryResumeDisposalResult, error) {
	r, _ := f.ordinaryDisposalHelperFake.ExecuteOrdinaryResumeDisposal(ctx, q)
	return r, f.late.publish(&r.CompletedAt, func() string { return r.SHA256() })
}

type ckp100OrdinaryRecoveryFake struct {
	*ordinaryHelperFake
	late *lateReceipt
}

func (f ckp100OrdinaryRecoveryFake) ExecuteOrdinaryResumeRecovery(ctx context.Context, q hostruntime.OrdinaryResumeRecoveryExecution) (hostruntime.OrdinaryResumeRecoveryResult, error) {
	r, _ := f.ordinaryHelperFake.ExecuteOrdinaryResumeRecovery(ctx, q)
	return r, f.late.publish(&r.CompletedAt, func() string { return r.SHA256() })
}

type ckp100OrdinaryRepairFake struct {
	*ordinaryRepairHelperFake
	late *lateReceipt
}

func (f ckp100OrdinaryRepairFake) ExecuteOrdinaryResumeRecoveryRepair(ctx context.Context, q hostruntime.OrdinaryResumeRecoveryRepairExecution) (hostruntime.OrdinaryResumeRecoveryRepairResult, error) {
	r, _ := f.ordinaryRepairHelperFake.ExecuteOrdinaryResumeRecoveryRepair(ctx, q)
	return r, f.late.publish(&r.Recovery.CompletedAt, func() string { return r.SHA256() })
}

type ckp100CollectFake struct {
	*transitionCollectHelperFake
	late *lateReceipt
}

func (f ckp100CollectFake) CollectTransitionCheckpoint(ctx context.Context, c hostruntime.TransitionCollectCommand) (hostruntime.TransitionCollectResult, error) {
	r, _ := f.transitionCollectHelperFake.CollectTransitionCheckpoint(ctx, c)
	err := f.late.publish(&r.CompletedAt, func() string { r = transitiontest.CollectResult(c, r.CompletedAt); return r.SHA256() })
	return r, err
}

type ckp100CleanupFake struct {
	*transitionCleanupHelperFake
	late *lateReceipt
}

func (f ckp100CleanupFake) CleanupTransitionCheckpoint(ctx context.Context, c hostruntime.TransitionCleanupCommand) (hostruntime.TransitionCleanupResult, error) {
	r, _ := f.transitionCleanupHelperFake.CleanupTransitionCheckpoint(ctx, c)
	err := f.late.publish(&r.CompletedAt, func() string { r = transitiontest.CleanupResult(c, r.CompletedAt); return ckp100JSONSHA(r) })
	return r, err
}

// ckp100Family describes one helper handler whose durable receipt must be
// decided by its completion time, not by when the response is built.
type ckp100Family[X any] struct {
	name, path, scope           string
	node, generation, operation string
	// execution builds the execution for a preparation (or execution window)
	// that ends at prepExpires; grantExpires bounds an execution window.
	execution func(now, prepExpires, grantExpires time.Time) X
	// replay, when the family replays an existing receipt, returns the
	// execution of a later preparation that names an earlier receipt stamped
	// at old, and that receipt.
	replay      func(x X, old time.Time) (X, any)
	sha         func(X) string
	prepExpires func(X) time.Time
	request     func(X, executiongrant.Grant) any
	manager     func(*lateReceipt) persistentRuntime
	resultSHA   func([]byte) string
}

// ckp100JSONSHA digests a receipt type without its own digest.
func ckp100JSONSHA(v any) string {
	raw, _ := json.Marshal(v)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func decodeSHA[R interface{ SHA256() string }](raw []byte) string {
	var r R
	if json.Unmarshal(raw, &r) != nil {
		return ""
	}
	return r.SHA256()
}

func runCKP100Handler[X any](t *testing.T, f ckp100Family[X]) {
	kinds := []string{"stamped_inside_grant", "stamped_at_grant_expiry", "stamped_before_grant", "stamped_at_preparation_expiry", "executor_refused", "foreign_trust", "trust_rotated_during_execution"}
	if f.replay != nil {
		kinds = append(kinds, "replayed_existing_receipt")
	}
	for _, kind := range kinds {
		t.Run(f.name+"/"+kind, func(t *testing.T) {
			t.Parallel()
			now := time.Now().UTC()
			// The grant starts after preparation (within the 5 s issue skew),
			// so only its own issue bound refuses a receipt stamped before it.
			issued := now.Add(100 * time.Millisecond)
			expires := issued.Add(time.Second)
			prepExpires := now.Add(20 * time.Second)
			if kind == "stamped_at_preparation_expiry" {
				// The preparation (or execution window) ends before the grant,
				// so the execution window is the preparation's.
				prepExpires = expires.Add(-200 * time.Millisecond)
			}
			x := f.execution(now, prepExpires, expires)
			late := &lateReceipt{release: expires.Add(100 * time.Millisecond)}
			if kind == "replayed_existing_receipt" {
				// An existing receipt, stamped well before this grant was issued
				// (beyond the 5 s issue skew), under an earlier preparation.
				x, late.existing = f.replay(x, now.Add(-time.Minute))
			}
			key, _ := executiongrant.GenerateKey()
			signer, _ := executiongrant.NewSigner(key)
			grant, err := signer.SignCheckpoint(f.scope, f.sha(x), f.node, f.generation, f.operation, issued, expires)
			if err != nil {
				t.Fatal(err)
			}
			late.stamp = func() time.Time {
				switch kind {
				case "stamped_at_grant_expiry":
					return grant.Payload.ExpiresAt
				case "stamped_before_grant":
					return grant.Payload.IssuedAt.Add(-time.Nanosecond)
				case "stamped_at_preparation_expiry":
					return f.prepExpires(x)
				}
				return grant.Payload.ExpiresAt.Add(-time.Nanosecond)
			}
			if kind == "executor_refused" {
				late.err = errors.New("lost before receipt")
			}
			h := &runtimeHandler{manager: f.manager(late), trust: RuntimeTrust{NodeID: f.node, PublicKey: signer.PublicKey()}, historicalGeneration: f.generation}
			other, _ := executiongrant.GenerateKey()
			otherSigner, _ := executiongrant.NewSigner(other)
			switch kind {
			case "foreign_trust":
				// The receipt-time binding never replaces the signature binding.
				h.trust.PublicKey = otherSigner.PublicKey()
			case "trust_rotated_during_execution":
				// Verification at the receipt's time still binds the helper's
				// current trust, not only the request-time trust.
				late.during = func() { h.trust.PublicKey = otherSigner.PublicKey() }
			}
			raw, _ := json.Marshal(f.request(x, grant))
			request := httptest.NewRequest("POST", checkpointPrefix+f.path, bytes.NewReader(raw))
			request.Header.Set("Content-Type", "application/json")
			response := httptest.NewRecorder()
			h.ServeHTTP(response, request)
			if kind != "foreign_trust" && !time.Now().After(grant.Payload.ExpiresAt) {
				t.Fatal("response was built before the grant expired; fixture does not exercise CKP-18")
			}
			switch kind {
			case "stamped_inside_grant", "replayed_existing_receipt":
				if response.Code != 200 || late.committed == "" || f.resultSHA(response.Body.Bytes()) != late.committed {
					t.Fatalf("durable receipt refused after grant expiry: %d %s", response.Code, response.Body.String())
				}
			default:
				if response.Code == 200 {
					t.Fatalf("%s accepted: %s", kind, response.Body.String())
				}
				if kind == "foreign_trust" && late.calls != 0 {
					t.Fatal("foreign grant reached executor")
				}
			}
		})
	}
}

// transitionPreparation fields shared by the retirement-family fixtures.
const ckp100Session, ckp100Earlier = "dddddddddddddddddddddddddddddddd", "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"

// CKP-100: every sibling handler of CKP-18 decides a returned durable receipt
// by its own completion time inside the grant, not by the response time.
func TestSiblingHandlersDecideByReceiptNotResponseTime(t *testing.T) {
	inv := strings.Repeat("a", 64)
	{
		c := disposalHelperCommand()
		prep := func(now, until time.Time, session string) hostruntime.CheckpointResumeDisposalPreparation {
			q := hostruntime.CheckpointResumeDisposalPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: until}
			return hostruntime.CheckpointResumeDisposalPreparation{Version: 1, CommandSHA256: c.SHA256(), RequestSHA256: q.SHA256(), SessionID: session, InventorySHA256: inv, PreparedAt: now, ExpiresAt: until}
		}
		runCKP100Handler(t, ckp100Family[hostruntime.CheckpointResumeDisposalExecution]{
			name: "resume_disposal", path: "resume-disposal", scope: executiongrant.CheckpointResumeDisposalScope,
			node: c.Retirement.Command.Resume.Manifest.Source.NodeID, generation: c.Retirement.Command.Resume.Identity.NodeGenerationSHA256, operation: c.OperationID,
			execution: func(now, until, _ time.Time) hostruntime.CheckpointResumeDisposalExecution {
				return hostruntime.CheckpointResumeDisposalExecution{Command: c, Preparation: prep(now, until, ckp100Session)}
			},
			replay: func(x hostruntime.CheckpointResumeDisposalExecution, old time.Time) (hostruntime.CheckpointResumeDisposalExecution, any) {
				// This command is issued at test start; no preparation precedes it.
				if old.Before(c.IssuedAt) {
					old = c.IssuedAt
				}
				r, _ := (&disposalHelperFake{}).DisposeCheckpointResume(context.Background(), hostruntime.CheckpointResumeDisposalExecution{Command: c, Preparation: prep(old, x.Preparation.ExpiresAt, ckp100Earlier)})
				r.CompletedAt = old
				x.Preparation.ExistingResultSHA256 = r.SHA256()
				return x, r
			},
			sha:         func(x hostruntime.CheckpointResumeDisposalExecution) string { return x.SHA256() },
			prepExpires: func(x hostruntime.CheckpointResumeDisposalExecution) time.Time { return x.Preparation.ExpiresAt },
			request: func(x hostruntime.CheckpointResumeDisposalExecution, g executiongrant.Grant) any {
				return checkpointResumeDisposalExecuteRequest{x, g}
			},
			manager:   func(l *lateReceipt) persistentRuntime { return ckp100ResumeDisposalFake{&disposalHelperFake{}, l} },
			resultSHA: decodeSHA[hostruntime.CheckpointResumeDisposalResult],
		})
	}
	{
		c := retirementHelperCommand()
		prep := func(now, until time.Time, session string) hostruntime.CheckpointResumeRetirementPreparation {
			q := hostruntime.CheckpointResumeRetirementPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: until}
			return hostruntime.CheckpointResumeRetirementPreparation{Version: 1, CommandSHA256: c.SHA256(), RequestSHA256: q.SHA256(), SessionID: session, InventorySHA256: inv, PreparedAt: now, ExpiresAt: until}
		}
		runCKP100Handler(t, ckp100Family[hostruntime.CheckpointResumeRetirementExecution]{
			name: "resume_retirement", path: "resume-retirement", scope: executiongrant.CheckpointResumeRetirementScope,
			node: c.Resume.Manifest.Source.NodeID, generation: c.Resume.Identity.NodeGenerationSHA256, operation: c.OperationID,
			execution: func(now, until, _ time.Time) hostruntime.CheckpointResumeRetirementExecution {
				return hostruntime.CheckpointResumeRetirementExecution{Command: c, Preparation: prep(now, until, ckp100Session)}
			},
			replay: func(x hostruntime.CheckpointResumeRetirementExecution, old time.Time) (hostruntime.CheckpointResumeRetirementExecution, any) {
				// This command is issued at test start; no preparation precedes it.
				if old.Before(c.IssuedAt) {
					old = c.IssuedAt
				}
				r, _ := (&retirementHelperFake{}).RetireCheckpointResume(context.Background(), hostruntime.CheckpointResumeRetirementExecution{Command: c, Preparation: prep(old, x.Preparation.ExpiresAt, ckp100Earlier)})
				r.CompletedAt = old
				x.Preparation.ExistingResultSHA256 = r.SHA256()
				return x, r
			},
			sha:         func(x hostruntime.CheckpointResumeRetirementExecution) string { return x.SHA256() },
			prepExpires: func(x hostruntime.CheckpointResumeRetirementExecution) time.Time { return x.Preparation.ExpiresAt },
			request: func(x hostruntime.CheckpointResumeRetirementExecution, g executiongrant.Grant) any {
				return checkpointResumeRetirementExecuteRequest{x, g}
			},
			manager:   func(l *lateReceipt) persistentRuntime { return ckp100ResumeRetirementFake{&retirementHelperFake{}, l} },
			resultSHA: decodeSHA[hostruntime.CheckpointResumeRetirementResult],
		})
	}
	{
		c := transitionAmbiguousHelperCommand()
		prep := func(now, until time.Time, session string) hostruntime.TransitionAmbiguousPreparation {
			q := hostruntime.TransitionAmbiguousPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: until}
			return hostruntime.TransitionAmbiguousPreparation{Version: 1, CommandSHA256: c.SHA256(), RequestSHA256: q.SHA256(), SessionID: session, InventorySHA256: inv, PreparedAt: now, ExpiresAt: until}
		}
		runCKP100Handler(t, ckp100Family[hostruntime.TransitionAmbiguousExecution]{
			name: "transition_ambiguous", path: "transition-ambiguous", scope: executiongrant.CheckpointTransitionAmbiguousScope,
			node: c.Execution.Request.Command.Manifest.Source.NodeID, generation: c.Execution.Request.Command.Identity.NodeGenerationSHA256, operation: c.OperationID,
			execution: func(now, until, _ time.Time) hostruntime.TransitionAmbiguousExecution {
				return hostruntime.TransitionAmbiguousExecution{Command: c, Preparation: prep(now, until, ckp100Session)}
			},
			replay: func(x hostruntime.TransitionAmbiguousExecution, old time.Time) (hostruntime.TransitionAmbiguousExecution, any) {
				r, _ := (&transitionAmbiguousHelperFake{}).ExecuteTransitionAmbiguous(context.Background(), hostruntime.TransitionAmbiguousExecution{Command: c, Preparation: prep(old, x.Preparation.ExpiresAt, ckp100Earlier)})
				r.CompletedAt, r.Absence.ObservedAt = old, old
				x.Preparation.ExistingResultSHA256 = r.SHA256()
				return x, r
			},
			sha:         func(x hostruntime.TransitionAmbiguousExecution) string { return x.SHA256() },
			prepExpires: func(x hostruntime.TransitionAmbiguousExecution) time.Time { return x.Preparation.ExpiresAt },
			request: func(x hostruntime.TransitionAmbiguousExecution, g executiongrant.Grant) any {
				return checkpointTransitionAmbiguousExecuteRequest{x, g}
			},
			manager: func(l *lateReceipt) persistentRuntime {
				return ckp100TransitionAmbiguousFake{&transitionAmbiguousHelperFake{}, l}
			},
			resultSHA: decodeSHA[hostruntime.TransitionAmbiguousResult],
		})
	}
	{
		c := transitionAmbiguousDisposalHelperCommand()
		prep := func(now, until time.Time, session string) hostruntime.TransitionAmbiguousDisposalPreparation {
			q := hostruntime.TransitionAmbiguousDisposalPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: until}
			return hostruntime.TransitionAmbiguousDisposalPreparation{Version: 1, CommandSHA256: c.SHA256(), RequestSHA256: q.SHA256(), SessionID: session, InventorySHA256: inv, PreparedAt: now, ExpiresAt: until}
		}
		runCKP100Handler(t, ckp100Family[hostruntime.TransitionAmbiguousDisposalExecution]{
			name: "ambiguous_disposal", path: "transition-ambiguous-disposal", scope: executiongrant.CheckpointTransitionAmbiguousDisposalScope,
			node: c.Retirement.Command.Execution.Request.Command.Manifest.Source.NodeID, generation: c.Retirement.Command.Execution.Request.Command.Identity.NodeGenerationSHA256, operation: c.OperationID,
			execution: func(now, until, _ time.Time) hostruntime.TransitionAmbiguousDisposalExecution {
				return hostruntime.TransitionAmbiguousDisposalExecution{Command: c, Preparation: prep(now, until, ckp100Session)}
			},
			replay: func(x hostruntime.TransitionAmbiguousDisposalExecution, old time.Time) (hostruntime.TransitionAmbiguousDisposalExecution, any) {
				r, _ := (&transitionAmbiguousDisposalHelperFake{}).DisposeTransitionAmbiguousCopy(context.Background(), hostruntime.TransitionAmbiguousDisposalExecution{Command: c, Preparation: prep(old, x.Preparation.ExpiresAt, ckp100Earlier)})
				r.CompletedAt, r.Drain.DrainedAt = old, old
				x.Preparation.ExistingResultSHA256 = r.SHA256()
				return x, r
			},
			sha:         func(x hostruntime.TransitionAmbiguousDisposalExecution) string { return x.SHA256() },
			prepExpires: func(x hostruntime.TransitionAmbiguousDisposalExecution) time.Time { return x.Preparation.ExpiresAt },
			request: func(x hostruntime.TransitionAmbiguousDisposalExecution, g executiongrant.Grant) any {
				return checkpointTransitionAmbiguousDisposalExecuteRequest{x, g}
			},
			manager: func(l *lateReceipt) persistentRuntime {
				return ckp100AmbiguousDisposalFake{&transitionAmbiguousDisposalHelperFake{}, l}
			},
			resultSHA: decodeSHA[hostruntime.TransitionAmbiguousDisposalResult],
		})
	}
	{
		c := transitionDisposalHelperCommand()
		prep := func(now, until time.Time, session string) hostruntime.TransitionDisposalPreparation {
			q := hostruntime.TransitionDisposalPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: until}
			return hostruntime.TransitionDisposalPreparation{Version: 1, CommandSHA256: c.SHA256(), RequestSHA256: q.SHA256(), SessionID: session, InventorySHA256: inv, PreparedAt: now, ExpiresAt: until}
		}
		runCKP100Handler(t, ckp100Family[hostruntime.TransitionDisposalExecution]{
			name: "transition_disposal", path: "transition-disposal", scope: executiongrant.CheckpointTransitionDisposalScope,
			node: c.Retirement.Command.Resume.Manifest.Source.NodeID, generation: c.Retirement.Command.Resume.Identity.NodeGenerationSHA256, operation: c.OperationID,
			execution: func(now, until, _ time.Time) hostruntime.TransitionDisposalExecution {
				return hostruntime.TransitionDisposalExecution{Command: c, Preparation: prep(now, until, ckp100Session)}
			},
			replay: func(x hostruntime.TransitionDisposalExecution, old time.Time) (hostruntime.TransitionDisposalExecution, any) {
				r, _ := (&transitionDisposalHelperFake{}).DisposeTransitionCopy(context.Background(), hostruntime.TransitionDisposalExecution{Command: c, Preparation: prep(old, x.Preparation.ExpiresAt, ckp100Earlier)})
				r.CompletedAt = old
				x.Preparation.ExistingResultSHA256 = r.SHA256()
				return x, r
			},
			sha:         func(x hostruntime.TransitionDisposalExecution) string { return x.SHA256() },
			prepExpires: func(x hostruntime.TransitionDisposalExecution) time.Time { return x.Preparation.ExpiresAt },
			request: func(x hostruntime.TransitionDisposalExecution, g executiongrant.Grant) any {
				return checkpointTransitionDisposalExecuteRequest{x, g}
			},
			manager: func(l *lateReceipt) persistentRuntime {
				return ckp100TransitionDisposalFake{&transitionDisposalHelperFake{}, l}
			},
			resultSHA: decodeSHA[hostruntime.TransitionDisposalResult],
		})
	}
	{
		c := transitionPredecessorDisposalHelperCommand()
		prep := func(now, until time.Time, session string) hostruntime.TransitionPredecessorDisposalPreparation {
			q := hostruntime.TransitionPredecessorDisposalPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: until}
			return hostruntime.TransitionPredecessorDisposalPreparation{Version: 1, CommandSHA256: c.SHA256(), RequestSHA256: q.SHA256(), SessionID: session, InventorySHA256: inv, PreparedAt: now, ExpiresAt: until}
		}
		runCKP100Handler(t, ckp100Family[hostruntime.TransitionPredecessorDisposalExecution]{
			name: "predecessor_disposal", path: "transition-predecessor-disposal", scope: executiongrant.CheckpointTransitionPredecessorDisposalScope,
			node: c.Transition.Manifest.Source.NodeID, generation: c.Transition.Identity.NodeGenerationSHA256, operation: c.OperationID,
			execution: func(now, until, _ time.Time) hostruntime.TransitionPredecessorDisposalExecution {
				return hostruntime.TransitionPredecessorDisposalExecution{Command: c, Preparation: prep(now, until, ckp100Session)}
			},
			replay: func(x hostruntime.TransitionPredecessorDisposalExecution, old time.Time) (hostruntime.TransitionPredecessorDisposalExecution, any) {
				r, _ := (&transitionPredecessorDisposalHelperFake{}).DisposeTransitionPredecessorCopy(context.Background(), hostruntime.TransitionPredecessorDisposalExecution{Command: c, Preparation: prep(old, x.Preparation.ExpiresAt, ckp100Earlier)})
				r.CompletedAt = old
				x.Preparation.ExistingResultSHA256 = r.SHA256()
				return x, r
			},
			sha:         func(x hostruntime.TransitionPredecessorDisposalExecution) string { return x.SHA256() },
			prepExpires: func(x hostruntime.TransitionPredecessorDisposalExecution) time.Time { return x.Preparation.ExpiresAt },
			request: func(x hostruntime.TransitionPredecessorDisposalExecution, g executiongrant.Grant) any {
				return checkpointTransitionPredecessorDisposalExecuteRequest{x, g}
			},
			manager: func(l *lateReceipt) persistentRuntime {
				return ckp100PredecessorDisposalFake{&transitionPredecessorDisposalHelperFake{}, l}
			},
			resultSHA: decodeSHA[hostruntime.TransitionPredecessorDisposalResult],
		})
	}
	{
		c := transitionTerminalHelperCommand()
		prep := func(now, until time.Time, session string) hostruntime.TransitionTerminalPreparation {
			q := hostruntime.TransitionTerminalPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: until}
			return hostruntime.TransitionTerminalPreparation{Version: 1, CommandSHA256: c.SHA256(), RequestSHA256: q.SHA256(), SessionID: session, InventorySHA256: inv, PreparedAt: now, ExpiresAt: until}
		}
		runCKP100Handler(t, ckp100Family[hostruntime.TransitionTerminalExecution]{
			name: "transition_terminal", path: "transition-terminal", scope: executiongrant.CheckpointTransitionTerminalScope,
			node: c.Resume.Manifest.Source.NodeID, generation: c.Resume.Identity.NodeGenerationSHA256, operation: c.OperationID,
			execution: func(now, until, _ time.Time) hostruntime.TransitionTerminalExecution {
				return hostruntime.TransitionTerminalExecution{Command: c, Preparation: prep(now, until, ckp100Session)}
			},
			replay: func(x hostruntime.TransitionTerminalExecution, old time.Time) (hostruntime.TransitionTerminalExecution, any) {
				r, _ := (&transitionTerminalHelperFake{}).ExecuteTransitionTerminal(context.Background(), hostruntime.TransitionTerminalExecution{Command: c, Preparation: prep(old, x.Preparation.ExpiresAt, ckp100Earlier)})
				r.CompletedAt = old
				x.Preparation.ExistingResultSHA256 = r.SHA256()
				return x, r
			},
			sha:         func(x hostruntime.TransitionTerminalExecution) string { return x.SHA256() },
			prepExpires: func(x hostruntime.TransitionTerminalExecution) time.Time { return x.Preparation.ExpiresAt },
			request: func(x hostruntime.TransitionTerminalExecution, g executiongrant.Grant) any {
				return checkpointTransitionTerminalExecuteRequest{x, g}
			},
			manager:   func(l *lateReceipt) persistentRuntime { return ckp100TerminalFake{&transitionTerminalHelperFake{}, l} },
			resultSHA: decodeSHA[hostruntime.TransitionTerminalResult],
		})
	}
	{
		c := ordinaryDisposalHelperCommand()
		runCKP100Handler(t, ckp100Family[hostruntime.OrdinaryResumeDisposalExecution]{
			name: "ordinary_disposal", path: "ordinary-resume-disposal", scope: executiongrant.OrdinaryResumeDisposalScope,
			node: c.Recovery.Command.Resume.Manifest.Source.NodeID, generation: c.Recovery.Command.Resume.Identity.NodeGenerationSHA256, operation: c.OperationID,
			execution: func(now, until, _ time.Time) hostruntime.OrdinaryResumeDisposalExecution {
				q := hostruntime.OrdinaryResumeDisposalPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: until}
				return hostruntime.OrdinaryResumeDisposalExecution{Command: c, Preparation: ordinaryDisposalHelperPreparation(q)}
			},
			sha:         func(x hostruntime.OrdinaryResumeDisposalExecution) string { return x.SHA256() },
			prepExpires: func(x hostruntime.OrdinaryResumeDisposalExecution) time.Time { return x.Preparation.ExpiresAt },
			request: func(x hostruntime.OrdinaryResumeDisposalExecution, g executiongrant.Grant) any {
				return ordinaryResumeDisposalExecuteRequest{x, g}
			},
			manager: func(l *lateReceipt) persistentRuntime {
				return ckp100OrdinaryDisposalFake{&ordinaryDisposalHelperFake{}, l}
			},
			resultSHA: decodeSHA[hostruntime.OrdinaryResumeDisposalResult],
		})
	}
	{
		c := ordinaryHelperCommand()
		runCKP100Handler(t, ckp100Family[hostruntime.OrdinaryResumeRecoveryExecution]{
			name: "ordinary_recovery", path: "ordinary-resume-recovery", scope: executiongrant.OrdinaryResumeRecoveryScope,
			node: c.Resume.Manifest.Source.NodeID, generation: c.Resume.Identity.NodeGenerationSHA256, operation: c.OperationID,
			execution: func(now, until, _ time.Time) hostruntime.OrdinaryResumeRecoveryExecution {
				q := hostruntime.OrdinaryResumeRecoveryPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: until}
				return hostruntime.OrdinaryResumeRecoveryExecution{Command: c, Preparation: ordinaryHelperPreparation(q)}
			},
			sha:         func(x hostruntime.OrdinaryResumeRecoveryExecution) string { return x.SHA256() },
			prepExpires: func(x hostruntime.OrdinaryResumeRecoveryExecution) time.Time { return x.Preparation.ExpiresAt },
			request: func(x hostruntime.OrdinaryResumeRecoveryExecution, g executiongrant.Grant) any {
				return ordinaryResumeRecoveryExecuteRequest{x, g}
			},
			manager:   func(l *lateReceipt) persistentRuntime { return ckp100OrdinaryRecoveryFake{&ordinaryHelperFake{}, l} },
			resultSHA: decodeSHA[hostruntime.OrdinaryResumeRecoveryResult],
		})
	}
	{
		c := ordinaryRepairHelperCommand()
		runCKP100Handler(t, ckp100Family[hostruntime.OrdinaryResumeRecoveryRepairExecution]{
			name: "recovery_repair", path: "ordinary-resume-recovery-repair", scope: executiongrant.OrdinaryResumeRecoveryRepairScope,
			node: c.Command.Resume.Manifest.Source.NodeID, generation: c.Command.Resume.Identity.NodeGenerationSHA256, operation: c.RepairID,
			execution: func(now, until, _ time.Time) hostruntime.OrdinaryResumeRecoveryRepairExecution {
				q := hostruntime.OrdinaryResumeRecoveryRepairPreparationRequest{Version: 1, Repair: c, Request: hostruntime.OrdinaryResumeRecoveryPreparationRequest{Version: 1, Command: c.Command, IssuedAt: now, ExpiresAt: until}}
				return hostruntime.OrdinaryResumeRecoveryRepairExecution{Repair: c, Preparation: ordinaryRepairHelperPreparation(q)}
			},
			sha: func(x hostruntime.OrdinaryResumeRecoveryRepairExecution) string { return x.SHA256() },
			prepExpires: func(x hostruntime.OrdinaryResumeRecoveryRepairExecution) time.Time {
				return x.Preparation.Preparation.ExpiresAt
			},
			request: func(x hostruntime.OrdinaryResumeRecoveryRepairExecution, g executiongrant.Grant) any {
				return ordinaryResumeRecoveryRepairExecuteRequest{x, g}
			},
			manager: func(l *lateReceipt) persistentRuntime {
				return ckp100OrdinaryRepairFake{&ordinaryRepairHelperFake{}, l}
			},
			resultSHA: decodeSHA[hostruntime.OrdinaryResumeRecoveryRepairResult],
		})
	}
	{
		c, _ := transitiontest.Collect()
		runCKP100Handler(t, ckp100Family[hostruntime.TransitionCollectExecution]{
			name: "transition_collect", path: "transition-collect", scope: executiongrant.CheckpointTransitionCollectScope,
			node: c.Resume.Command.Manifest.Source.NodeID, generation: c.Resume.Command.Identity.NodeGenerationSHA256, operation: c.OperationID,
			execution: func(now, until, grantExpires time.Time) hostruntime.TransitionCollectExecution {
				if grantExpires.Before(until) {
					until = grantExpires
				}
				return hostruntime.TransitionCollectExecution{Version: 1, Command: c, DeliveryID: strings.Repeat("a", 32), IssuedAt: now, ExpiresAt: until}
			},
			sha:         func(x hostruntime.TransitionCollectExecution) string { return x.SHA256() },
			prepExpires: func(x hostruntime.TransitionCollectExecution) time.Time { return x.ExpiresAt },
			request: func(x hostruntime.TransitionCollectExecution, g executiongrant.Grant) any {
				return TransitionCollectRequest{x, g}
			},
			manager:   func(l *lateReceipt) persistentRuntime { return ckp100CollectFake{&transitionCollectHelperFake{}, l} },
			resultSHA: decodeSHA[hostruntime.TransitionCollectResult],
		})
	}
	{
		c := transitiontest.Cleanup()
		runCKP100Handler(t, ckp100Family[hostruntime.TransitionCleanupExecution]{
			name: "transition_cleanup", path: "transition-cleanup", scope: executiongrant.CheckpointTransitionCleanupScope,
			node: c.NodeID, generation: c.NodeGenerationSHA256, operation: c.OperationID,
			execution: func(now, until, grantExpires time.Time) hostruntime.TransitionCleanupExecution {
				if grantExpires.Before(until) {
					until = grantExpires
				}
				return hostruntime.TransitionCleanupExecution{Version: 1, Command: c, DeliveryID: strings.Repeat("a", 32), IssuedAt: now, ExpiresAt: until}
			},
			sha:         func(x hostruntime.TransitionCleanupExecution) string { return x.SHA256() },
			prepExpires: func(x hostruntime.TransitionCleanupExecution) time.Time { return x.ExpiresAt },
			request: func(x hostruntime.TransitionCleanupExecution, g executiongrant.Grant) any {
				return TransitionCleanupRequest{x, g}
			},
			manager: func(l *lateReceipt) persistentRuntime { return ckp100CleanupFake{&transitionCleanupHelperFake{}, l} },
			resultSHA: func(raw []byte) string {
				var r hostruntime.TransitionCleanupResult
				if json.Unmarshal(raw, &r) != nil {
					return ""
				}
				return ckp100JSONSHA(r)
			},
		})
	}
}
