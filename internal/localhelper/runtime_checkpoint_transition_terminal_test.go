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

type transitionTerminalDeadlineRecorder struct {
	*httptest.ResponseRecorder
	deadline time.Time
}

func (w *transitionTerminalDeadlineRecorder) SetWriteDeadline(deadline time.Time) error {
	w.deadline = deadline
	return nil
}

func transitionTerminalHelperCommand() hostruntime.TransitionTerminalCommand {
	return transitiontest.Terminal()
}

type transitionTerminalHelperFake struct {
	runtimeFake
	calls int
	bad   bool
}

func (f *transitionTerminalHelperFake) PrepareTransitionTerminal(_ context.Context, q hostruntime.TransitionTerminalPreparationRequest, _ string) (hostruntime.TransitionTerminalPreparation, error) {
	f.calls++
	p := hostruntime.TransitionTerminalPreparation{Version: 1, CommandSHA256: q.Command.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("c", 32), InventorySHA256: strings.Repeat("a", 64), PreparedAt: time.Now().UTC(), ExpiresAt: q.ExpiresAt}
	if f.bad {
		p.RequestSHA256 = strings.Repeat("b", 64)
	}
	return p, nil
}
func (f *transitionTerminalHelperFake) ExecuteTransitionTerminal(_ context.Context, q hostruntime.TransitionTerminalExecution) (hostruntime.TransitionTerminalResult, error) {
	f.calls++
	r := hostruntime.TransitionTerminalResult{Version: 1, Command: q.Command, Preparation: q.Preparation, QuarantineSHA256: q.Preparation.InventorySHA256, RetainedDiskMiB: 64, CompletedAt: time.Now().UTC()}
	if f.bad {
		r.Preparation.InventorySHA256 = strings.Repeat("c", 64)
	}
	return r, nil
}
func (f *transitionTerminalHelperFake) LookupTransitionTerminal(context.Context, hostruntime.TransitionTerminalCommand) (hostruntime.TransitionTerminalResult, bool, error) {
	f.calls++
	return hostruntime.TransitionTerminalResult{}, false, nil
}

func TestTransitionTerminalHelperSeparatesInventoryAndMutationAuthority(t *testing.T) {
	for _, action := range []string{"transition-terminal-prepare", "transition-terminal"} {
		for _, kind := range []string{"valid", "wrong_scope", "wrong_hash", "expired", "wrong_node", "changed_inventory", "invalid_result", "historical_match", "historical_wrong"} {
			t.Run(action+"/"+kind, func(t *testing.T) {
				c := transitionTerminalHelperCommand()
				now := time.Now().UTC()
				if !c.Valid() {
					t.Fatal("invalid command fixture")
				}
				q := hostruntime.TransitionTerminalPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(20 * time.Second)}
				p := hostruntime.TransitionTerminalPreparation{Version: 1, CommandSHA256: c.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("d", 32), InventorySHA256: strings.Repeat("a", 64), PreparedAt: now, ExpiresAt: q.ExpiresAt}
				x := hostruntime.TransitionTerminalExecution{Command: c, Preparation: p}
				scope, hash := executiongrant.CheckpointTransitionTerminalPrepareScope, q.SHA256()
				if action == "transition-terminal" {
					scope, hash = executiongrant.CheckpointTransitionTerminalScope, x.SHA256()
				}
				if kind == "wrong_scope" {
					if action == "transition-terminal" {
						scope = executiongrant.CheckpointTransitionTerminalPrepareScope
					} else {
						scope = executiongrant.CheckpointTransitionTerminalScope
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
				node := c.Resume.Manifest.Source.NodeID
				if kind == "wrong_node" {
					node = "foreign"
				}
				grant, err := signer.SignCheckpoint(scope, hash, node, c.Resume.Identity.NodeGenerationSHA256, c.OperationID, issued, expires)
				if err != nil {
					t.Fatal(err)
				}
				if kind == "changed_inventory" {
					x.Preparation.InventorySHA256 = strings.Repeat("b", 64)
					q.ExpiresAt = q.ExpiresAt.Add(-time.Second)
				}
				var in any = checkpointTransitionTerminalPrepareRequest{q, grant}
				if action == "transition-terminal" {
					in = checkpointTransitionTerminalExecuteRequest{x, grant}
				}
				raw, _ := json.Marshal(in)
				fake := &transitionTerminalHelperFake{bad: kind == "invalid_result"}
				h := runtimeHandler{manager: fake, trust: RuntimeTrust{NodeID: c.Resume.Manifest.Source.NodeID, PublicKey: signer.PublicKey()}}
				if kind == "historical_match" {
					h.historicalGeneration = c.Resume.Identity.NodeGenerationSHA256
				}
				if kind == "historical_wrong" {
					h.historicalGeneration = strings.Repeat("f", 64)
				}
				request := httptest.NewRequest("POST", checkpointPrefix+action, bytes.NewReader(raw))
				request.Header.Set("Content-Type", "application/json")
				response := &transitionTerminalDeadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
				h.ServeHTTP(response, request)
				if action == "transition-terminal-prepare" && (kind == "valid" || kind == "historical_match" || kind == "invalid_result") {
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
