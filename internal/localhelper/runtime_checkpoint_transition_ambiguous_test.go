package localhelper

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/transitiontest"
)

type transitionAmbiguousDeadlineRecorder struct {
	*httptest.ResponseRecorder
	deadline time.Time
}

func (w *transitionAmbiguousDeadlineRecorder) SetWriteDeadline(deadline time.Time) error {
	w.deadline = deadline
	return nil
}

func transitionAmbiguousHelperCommand() hostruntime.TransitionAmbiguousCommand {
	return transitiontest.AmbiguousDisposal().Retirement.Command
}

type transitionAmbiguousHelperFake struct {
	runtimeFake
	calls int
	bad   bool
}

func (f *transitionAmbiguousHelperFake) PrepareTransitionAmbiguous(_ context.Context, q hostruntime.TransitionAmbiguousPreparationRequest, _ string) (hostruntime.TransitionAmbiguousPreparation, error) {
	f.calls++
	p := hostruntime.TransitionAmbiguousPreparation{Version: 1, CommandSHA256: q.Command.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("c", 32), InventorySHA256: strings.Repeat("a", 64), PreparedAt: time.Now().UTC(), ExpiresAt: q.ExpiresAt}
	if f.bad {
		p.RequestSHA256 = strings.Repeat("b", 64)
	}
	return p, nil
}
func (f *transitionAmbiguousHelperFake) ExecuteTransitionAmbiguous(_ context.Context, q hostruntime.TransitionAmbiguousExecution) (hostruntime.TransitionAmbiguousResult, error) {
	f.calls++
	r := transitiontest.AmbiguousDisposal().Retirement
	r.Command = q.Command
	r.Preparation = q.Preparation
	r.Absence.ObservedAt = time.Now().UTC()
	r.CompletedAt = r.Absence.ObservedAt
	if f.bad {
		r.Preparation.InventorySHA256 = strings.Repeat("c", 64)
	}
	return r, nil
}
func (f *transitionAmbiguousHelperFake) LookupTransitionAmbiguous(context.Context, hostruntime.TransitionAmbiguousCommand) (hostruntime.TransitionAmbiguousResult, bool, error) {
	f.calls++
	return hostruntime.TransitionAmbiguousResult{}, false, nil
}

func TestTransitionAmbiguousHelperSeparatesInventoryAndMutationAuthority(t *testing.T) {
	for _, action := range []string{"transition-ambiguous-prepare", "transition-ambiguous"} {
		for _, kind := range []string{"valid", "wrong_scope", "wrong_hash", "expired", "wrong_node", "changed_inventory", "invalid_result", "historical_match", "historical_wrong"} {
			t.Run(action+"/"+kind, func(t *testing.T) {
				c := transitionAmbiguousHelperCommand()
				now := time.Now().UTC()
				if !c.Valid() {
					t.Fatal("invalid command fixture")
				}
				q := hostruntime.TransitionAmbiguousPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(20 * time.Second)}
				p := hostruntime.TransitionAmbiguousPreparation{Version: 1, CommandSHA256: c.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("d", 32), InventorySHA256: strings.Repeat("a", 64), PreparedAt: now, ExpiresAt: q.ExpiresAt}
				x := hostruntime.TransitionAmbiguousExecution{Command: c, Preparation: p}
				scope, hash := executiongrant.CheckpointTransitionAmbiguousPrepareScope, q.SHA256()
				if action == "transition-ambiguous" {
					scope, hash = executiongrant.CheckpointTransitionAmbiguousScope, x.SHA256()
				}
				if kind == "wrong_scope" {
					if action == "transition-ambiguous" {
						scope = executiongrant.CheckpointTransitionAmbiguousPrepareScope
					} else {
						scope = executiongrant.CheckpointTransitionAmbiguousScope
					}
				}
				if kind == "wrong_hash" {
					hash = strings.Repeat("f", 64)
				}
				key, _ := executiongrant.GenerateKey()
				signer, _ := executiongrant.NewSigner(key)
				issued, expires := now, now.Add(25*time.Second)
				if kind == "expired" {
					issued, expires = now.Add(-20*time.Second), now.Add(-time.Second)
				}
				node := c.Execution.Request.Command.Manifest.Source.NodeID
				if kind == "wrong_node" {
					node = "foreign"
				}
				grant, err := signer.SignCheckpoint(scope, hash, node, c.Execution.Request.Command.Identity.NodeGenerationSHA256, c.OperationID, issued, expires)
				if err != nil {
					t.Fatal(err)
				}
				if kind == "changed_inventory" {
					x.Preparation.InventorySHA256 = strings.Repeat("b", 64)
					q.ExpiresAt = q.ExpiresAt.Add(-time.Second)
				}
				var in any = checkpointTransitionAmbiguousPrepareRequest{q, grant}
				if action == "transition-ambiguous" {
					in = checkpointTransitionAmbiguousExecuteRequest{x, grant}
				}
				raw, _ := json.Marshal(in)
				fake := &transitionAmbiguousHelperFake{bad: kind == "invalid_result"}
				h := runtimeHandler{manager: fake, trust: RuntimeTrust{NodeID: c.Execution.Request.Command.Manifest.Source.NodeID, PublicKey: signer.PublicKey()}}
				if kind == "historical_match" {
					h.historicalGeneration = c.Execution.Request.Command.Identity.NodeGenerationSHA256
				}
				if kind == "historical_wrong" {
					h.historicalGeneration = strings.Repeat("f", 64)
				}
				request := httptest.NewRequest("POST", checkpointPrefix+action, bytes.NewReader(raw))
				request.Header.Set("Content-Type", "application/json")
				response := &transitionAmbiguousDeadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
				h.ServeHTTP(response, request)
				if action == "transition-ambiguous-prepare" && (kind == "valid" || kind == "historical_match" || kind == "invalid_result") {
					if !response.deadline.Equal(q.ExpiresAt) {
						t.Fatal("preparation response deadline is not signed expiry")
					}
				} else if !response.deadline.IsZero() {
					t.Fatal("ordinary or unauthorized request extended deadline")
				}
				if kind == "valid" || kind == "historical_match" {
					if response.Code != 200 || fake.calls != 1 {
						t.Fatalf("%d %s calls=%d", response.Code, response.Body.String(), fake.calls)
					}
				} else {
					if response.Code == 200 {
						t.Fatal("invalid accepted")
					}
					if kind != "invalid_result" && fake.calls != 0 {
						t.Fatal("unauthorized manager invocation")
					}
				}
			})
		}
	}
}
