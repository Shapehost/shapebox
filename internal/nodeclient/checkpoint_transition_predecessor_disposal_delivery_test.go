package nodeclient

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/transitiontest"
)

func TestTransitionPredecessorDisposalDeliveryRecovery(t *testing.T) {
	for _, mode := range []string{"fresh_delivery", "lost_completion_reply", "lost_helper_reply", "expired_preparation", "wrong_prepare_scope", "wrong_execution_scope"} {
		t.Run(mode, func(t *testing.T) {
			s := transitionPredecessorDisposalNodeFixture(t)
			q := s.TransitionPredecessorDisposal.Command
			if mode == "expired_preparation" {
				s.TransitionPredecessorDisposal.Command = q
				s.SHA256 = q.SHA256()
				old := hostruntime.TransitionPredecessorDisposalPreparationRequest{Version: 1, Command: q, IssuedAt: q.IssuedAt, ExpiresAt: q.IssuedAt.Add(time.Nanosecond)}
				prep := hostruntime.TransitionPredecessorDisposalPreparation{Version: 1, CommandSHA256: q.SHA256(), RequestSHA256: old.SHA256(), SessionID: strings.Repeat("c", 32), InventorySHA256: strings.Repeat("a", 64), PreparedAt: old.IssuedAt, ExpiresAt: old.ExpiresAt}
				s.Intent = true
				s.TransitionPredecessorDisposal.Request = &old
				s.TransitionPredecessorDisposal.Preparation = &prep
				s.TransitionPredecessorDisposal.ExecutionIntent = true
			}
			if !s.valid() {
				t.Fatal("invalid initial fixture")
			}
			key, err := executiongrant.GenerateKey()
			if err != nil {
				t.Fatal(err)
			}
			signer, err := executiongrant.NewSigner(key)
			if err != nil {
				t.Fatal(err)
			}
			sign := func(scope, hash string, now, until time.Time) executiongrant.Grant {
				g, err := signer.SignCheckpoint(scope, hash, q.Transition.Manifest.Source.NodeID, q.Transition.Identity.NodeGenerationSHA256, q.OperationID, now, until)
				if err != nil {
					t.Error(err)
				}
				return g
			}
			prepareCalls, executeCalls, lookupCalls, completions := 0, 0, 0, 0
			var durable *hostruntime.TransitionPredecessorDisposalResult
			open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				now := time.Now().UTC()
				switch r.URL.Path {
				case "/v1/nodes/checkpoints/transition-predecessor-disposal-prepare-authorize":
					request := hostruntime.TransitionPredecessorDisposalPreparationRequest{Version: 1, Command: q, IssuedAt: now, ExpiresAt: now.Add(25 * time.Second)}
					scope := executiongrant.CheckpointTransitionPredecessorDisposalPrepareScope
					if mode == "wrong_prepare_scope" {
						scope = executiongrant.CheckpointTransitionPredecessorDisposalScope
					}
					json.NewEncoder(w).Encode(map[string]any{"request": request, "grant": sign(scope, request.SHA256(), now, request.ExpiresAt)})
				case "/v1/nodes/checkpoints/transition-predecessor-disposal-authorize":
					var execution hostruntime.TransitionPredecessorDisposalExecution
					if err := json.NewDecoder(r.Body).Decode(&execution); err != nil {
						t.Error(err)
					}
					scope := executiongrant.CheckpointTransitionPredecessorDisposalScope
					if mode == "wrong_execution_scope" {
						scope = executiongrant.CheckpointTransitionPredecessorDisposalPrepareScope
					}
					json.NewEncoder(w).Encode(map[string]any{"grant": sign(scope, execution.SHA256(), now, now.Add(20*time.Second))})
				case "/v1/nodes/checkpoints/transition-predecessor-disposal-complete":
					completions++
					if mode == "lost_completion_reply" && completions == 1 {
						http.Error(w, "lost response", 500)
						return
					}
					var got hostruntime.TransitionPredecessorDisposalResult
					if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
						t.Error(err)
					}
					if durable == nil || got.SHA256() != durable.SHA256() {
						t.Error("changed durable result")
					}
					json.NewEncoder(w).Encode(map[string]any{"checkpoint": machines.TransitionPredecessorDisposalOperation{CheckpointID: s.CheckpointID, Command: q, Result: &got}})
				default:
					t.Error("unexpected request", r.URL.Path)
					http.Error(w, "denied", 403)
				}
			}))
			client := open()
			client.cfg.HelperSocket = "/fixture"
			lookup := func(context.Context, string, hostruntime.TransitionPredecessorDisposalCommand) (hostruntime.TransitionPredecessorDisposalResult, bool, error) {
				lookupCalls++
				if durable != nil {
					return *durable, true, nil
				}
				return hostruntime.TransitionPredecessorDisposalResult{}, false, nil
			}
			client.SetCheckpointRuntime(CheckpointRuntime{
				TransitionPredecessorDisposalLookup: lookup,
				TransitionPredecessorDisposalPrepare: func(_ context.Context, _ string, request hostruntime.TransitionPredecessorDisposalPreparationRequest, _ executiongrant.Grant) (hostruntime.TransitionPredecessorDisposalPreparation, error) {
					prepareCalls++
					records, err := client.readCheckpoints()
					if err != nil {
						t.Error(err)
					}
					journal := records[s.key()]
					if journal.TransitionPredecessorDisposal.Request == nil || journal.TransitionPredecessorDisposal.Request.SHA256() != request.SHA256() {
						t.Error("request not durable before preparation")
					}
					if mode == "expired_preparation" && !journal.Intent {
						t.Error("lost uncertain prior intent")
					}
					return hostruntime.TransitionPredecessorDisposalPreparation{Version: 1, CommandSHA256: q.SHA256(), RequestSHA256: request.SHA256(), SessionID: strings.Repeat("b", 32), InventorySHA256: strings.Repeat("a", 64), PreparedAt: time.Now().UTC(), ExpiresAt: request.ExpiresAt}, nil
				},
				TransitionPredecessorDisposalExecute: func(_ context.Context, _ string, e hostruntime.TransitionPredecessorDisposalExecution, _ executiongrant.Grant) (hostruntime.TransitionPredecessorDisposalResult, error) {
					executeCalls++
					records, err := client.readCheckpoints()
					if err != nil {
						t.Error(err)
					}
					journal := records[s.key()]
					if !journal.Intent || !journal.TransitionPredecessorDisposal.ExecutionIntent {
						t.Error("mutation without durable intent")
					}
					result := hostruntime.TransitionPredecessorDisposalResult{Version: 1, Command: q, Preparation: e.Preparation, QuarantineSHA256: q.Retirement.QuarantineSHA256, ObjectsRemoved: true, ReleasedCopyDiskMiB: q.CopyBudgetMiB(), CompletedAt: time.Now().UTC()}
					durable = &result
					if mode == "lost_helper_reply" {
						return hostruntime.TransitionPredecessorDisposalResult{}, errors.New("reply lost after durable helper completion")
					}
					return result, nil
				},
			})
			if err := func() error {
				if mode == "fresh_delivery" {
					return nil
				}
				return client.saveCheckpoint(s)
			}(); err != nil {
				t.Fatal(err)
			}
			err = client.DeliverTransitionRecovery(context.Background(), s.Phase, q.OperationID, s.SHA256)
			if strings.HasPrefix(mode, "wrong_") {
				client.Close()
				if err == nil || executeCalls != 0 || completions != 0 {
					t.Fatal("foreign scope reached mutation/completion", err, executeCalls, completions)
				}
				if mode == "wrong_prepare_scope" && prepareCalls != 0 {
					t.Fatal("foreign scope reached preparation")
				}
				return
			}
			if mode == "lost_helper_reply" {
				// CKP-100: one lookup in the same delivery adopts the durable
				// receipt, so a lost helper reply completes without redelivery.
				if err != nil || lookupCalls != 2 || completions != 1 {
					t.Fatal("durable receipt not adopted after lost helper reply", err, lookupCalls, completions)
				}
			} else if mode == "lost_completion_reply" {
				if err == nil {
					t.Fatal("lost completion reply hidden")
				}
				client.Close()
				client = open()
				client.cfg.HelperSocket = "/fixture"
				client.SetCheckpointRuntime(CheckpointRuntime{TransitionPredecessorDisposalLookup: lookup})
				records, readErr := client.readCheckpoints()
				if readErr != nil {
					t.Fatal(readErr)
				}
				pending := records[s.key()]
				if !pending.Intent || (mode == "lost_helper_reply" && pending.TransitionPredecessorDisposal.Result != nil) || (mode == "lost_completion_reply" && pending.TransitionPredecessorDisposal.Result == nil) {
					t.Fatal("uncertain mutation not journaled")
				}
				err = client.DeliverTransitionRecovery(context.Background(), s.Phase, q.OperationID, s.SHA256)
			}
			defer client.Close()
			if err != nil {
				t.Fatal(err)
			}
			wantCompletions := 1
			if mode == "lost_completion_reply" {
				wantCompletions = 2
			}
			if prepareCalls != 1 || executeCalls != 1 || completions != wantCompletions {
				t.Fatal("repeated mutation", prepareCalls, executeCalls, completions)
			}
			if mode == "lost_helper_reply" && lookupCalls != 2 {
				t.Fatal("missing recovery lookup", lookupCalls)
			}
		})
	}
}

func transitionPredecessorDisposalNodeFixture(t *testing.T) checkpointState {
	t.Helper()
	q := transitiontest.PredecessorDisposal()
	s := checkpointState{Version: 1, Phase: "transition-predecessor-disposal", CheckpointID: q.Transition.Manifest.CheckpointID, SHA256: q.SHA256(), TransitionPredecessorDisposal: &transitionPredecessorDisposalState{Command: q}}
	if !s.valid() {
		t.Fatal("invalid terminal fixture")
	}
	return s
}
