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

func TestTransitionAmbiguousDeliveryRecovery(t *testing.T) {
	for _, mode := range []string{"fresh_delivery", "lost_completion_reply", "lost_helper_reply", "expired_preparation", "wrong_prepare_scope", "wrong_execution_scope"} {
		t.Run(mode, func(t *testing.T) {
			s := transitionAmbiguousNodeFixture(t)
			q := s.TransitionAmbiguous.Command
			if mode == "expired_preparation" {
				s.TransitionAmbiguous.Command = q
				s.SHA256 = q.SHA256()
				old := hostruntime.TransitionAmbiguousPreparationRequest{Version: 1, Command: q, IssuedAt: q.IssuedAt, ExpiresAt: q.IssuedAt.Add(time.Nanosecond)}
				prep := hostruntime.TransitionAmbiguousPreparation{Version: 1, CommandSHA256: q.SHA256(), RequestSHA256: old.SHA256(), SessionID: strings.Repeat("c", 32), InventorySHA256: strings.Repeat("a", 64), PreparedAt: old.IssuedAt, ExpiresAt: old.ExpiresAt}
				s.Intent = true
				s.TransitionAmbiguous.Request = &old
				s.TransitionAmbiguous.Preparation = &prep
				s.TransitionAmbiguous.ExecutionIntent = true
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
				g, err := signer.SignCheckpoint(scope, hash, q.Execution.Request.Command.Manifest.Source.NodeID, q.Execution.Request.Command.Identity.NodeGenerationSHA256, q.OperationID, now, until)
				if err != nil {
					t.Error(err)
				}
				return g
			}
			prepareCalls, executeCalls, lookupCalls, completions := 0, 0, 0, 0
			var durable *hostruntime.TransitionAmbiguousResult
			open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				now := time.Now().UTC()
				switch r.URL.Path {
				case "/v1/nodes/checkpoints/transition-ambiguous-prepare-authorize":
					request := hostruntime.TransitionAmbiguousPreparationRequest{Version: 1, Command: q, IssuedAt: now, ExpiresAt: now.Add(25 * time.Second)}
					scope := executiongrant.CheckpointTransitionAmbiguousPrepareScope
					if mode == "wrong_prepare_scope" {
						scope = executiongrant.CheckpointTransitionAmbiguousScope
					}
					json.NewEncoder(w).Encode(map[string]any{"request": request, "grant": sign(scope, request.SHA256(), now, request.ExpiresAt)})
				case "/v1/nodes/checkpoints/transition-ambiguous-authorize":
					var execution hostruntime.TransitionAmbiguousExecution
					if err := json.NewDecoder(r.Body).Decode(&execution); err != nil {
						t.Error(err)
					}
					scope := executiongrant.CheckpointTransitionAmbiguousScope
					if mode == "wrong_execution_scope" {
						scope = executiongrant.CheckpointTransitionAmbiguousPrepareScope
					}
					json.NewEncoder(w).Encode(map[string]any{"grant": sign(scope, execution.SHA256(), now, now.Add(20*time.Second))})
				case "/v1/nodes/checkpoints/transition-ambiguous-complete":
					completions++
					if mode == "lost_completion_reply" && completions == 1 {
						http.Error(w, "lost response", 500)
						return
					}
					var got hostruntime.TransitionAmbiguousResult
					if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
						t.Error(err)
					}
					if durable == nil || got.SHA256() != durable.SHA256() {
						t.Error("changed durable result")
					}
					json.NewEncoder(w).Encode(map[string]any{"checkpoint": machines.TransitionAmbiguousOperation{CheckpointID: s.CheckpointID, Command: q, Result: &got}})
				default:
					t.Error("unexpected request", r.URL.Path)
					http.Error(w, "denied", 403)
				}
			}))
			client := open()
			client.cfg.HelperSocket = "/fixture"
			lookup := func(context.Context, string, hostruntime.TransitionAmbiguousCommand) (hostruntime.TransitionAmbiguousResult, bool, error) {
				lookupCalls++
				if durable != nil {
					return *durable, true, nil
				}
				return hostruntime.TransitionAmbiguousResult{}, false, nil
			}
			client.SetCheckpointRuntime(CheckpointRuntime{
				TransitionAmbiguousLookup: lookup,
				TransitionAmbiguousPrepare: func(_ context.Context, _ string, request hostruntime.TransitionAmbiguousPreparationRequest, _ executiongrant.Grant) (hostruntime.TransitionAmbiguousPreparation, error) {
					prepareCalls++
					records, err := client.readCheckpoints()
					if err != nil {
						t.Error(err)
					}
					journal := records[s.key()]
					if journal.TransitionAmbiguous.Request == nil || journal.TransitionAmbiguous.Request.SHA256() != request.SHA256() {
						t.Error("request not durable before preparation")
					}
					if mode == "expired_preparation" && !journal.Intent {
						t.Error("lost uncertain prior intent")
					}
					return hostruntime.TransitionAmbiguousPreparation{Version: 1, CommandSHA256: q.SHA256(), RequestSHA256: request.SHA256(), SessionID: strings.Repeat("b", 32), InventorySHA256: strings.Repeat("a", 64), PreparedAt: time.Now().UTC(), ExpiresAt: request.ExpiresAt}, nil
				},
				TransitionAmbiguousExecute: func(_ context.Context, _ string, e hostruntime.TransitionAmbiguousExecution, _ executiongrant.Grant) (hostruntime.TransitionAmbiguousResult, error) {
					executeCalls++
					records, err := client.readCheckpoints()
					if err != nil {
						t.Error(err)
					}
					journal := records[s.key()]
					if !journal.Intent || !journal.TransitionAmbiguous.ExecutionIntent {
						t.Error("mutation without durable intent")
					}
					result := transitiontest.AmbiguousDisposal().Retirement
					result.Command = q
					result.Preparation = e.Preparation
					result.Absence.ObservedAt = time.Now().UTC()
					result.CompletedAt = result.Absence.ObservedAt
					durable = &result
					if mode == "lost_helper_reply" {
						return hostruntime.TransitionAmbiguousResult{}, errors.New("reply lost after durable helper completion")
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
				client.SetCheckpointRuntime(CheckpointRuntime{TransitionAmbiguousLookup: lookup})
				records, readErr := client.readCheckpoints()
				if readErr != nil {
					t.Fatal(readErr)
				}
				pending := records[s.key()]
				if !pending.Intent || (mode == "lost_helper_reply" && pending.TransitionAmbiguous.Result != nil) || (mode == "lost_completion_reply" && pending.TransitionAmbiguous.Result == nil) {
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

func transitionAmbiguousNodeFixture(t *testing.T) checkpointState {
	t.Helper()
	q := transitiontest.AmbiguousDisposal().Retirement.Command
	s := checkpointState{Version: 1, Phase: "transition-ambiguous", CheckpointID: q.Execution.Request.Command.Manifest.CheckpointID, SHA256: q.SHA256(), TransitionAmbiguous: &transitionAmbiguousState{Command: q}}
	if !s.valid() {
		t.Fatal("invalid terminal fixture")
	}
	return s
}
